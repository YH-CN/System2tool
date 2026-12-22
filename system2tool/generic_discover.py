"""Generic, Model-Agnostic API Discovery -> Two-Level Domain-Partitioned Specs (`specs/<site>/<domain>.json`).

Engineered for strict contract fidelity, safety boundaries, and auditable quality reporting:
1. Protocol login auto-detection (Seeyon DES / JSON POST / HTML Form & LDAP with CSRF) + `<meta name="csrf-token">` capture.
2. TLS verification enabled by default (`verify_ssl=True`) with enterprise `--ca-bundle` support and explicit `--insecure` opt-out.
3. Multi-document OpenAPI 3.x ingestion:
   - Merges path-level and operation-level `parameters` (operation overrides path by `(name, in)`).
   - Preserves `path`, `query`, `header`, and `cookie` parameter locations.
   - Records `request_content_type` (`application/json`, `application/x-www-form-urlencoded`) and explicitly flags unsupported encodings (`multipart/form-data`, etc.) instead of silently converting to JSON.
   - Accounts for all 8 HTTP methods (`get/post/put/delete/patch` + `head/options/trace` skip trace).
4. Runs GraphQL Introspection, multi-entry JS/Webpack route + HTTP method context inference, multiplexed JSON plugin gateway decomposition, and RPC stub + JS call-site arity extraction (even on hybrid sites that also expose partial OpenAPI).
5. Three-state safety classification (`read_only` | `write` | `unknown`): never defaults unknown operations to `read_only` and never auto-samples unconfirmed operations.
6. Atomic directory regeneration that removes stale domains cleanly while preserving manual edits in `specs/<site>/_overrides.json`.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import ssl
import time
import urllib.parse
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

import httpx

from .headless_cdp import CdpCaptureReport, run_headless_cdp_capture
from .js_ast_discover import JsAstAnalyzer
from .multipage_sso import (
    crawl_multipage_html_and_jquery,
    discover_federated_sso_targets,
    save_client_cookies,
)
from .response_status import sample_succeeded
from .scanner import (
    extract_js_endpoints,
    parse_rjs_stubs,
    probe_standard_specs,
)
from .session import ROOT_DIR, SESSION_DIR, cryptojs_des_encrypt

SPECS_DIR = ROOT_DIR / "specs"

ALL_HTTP_METHODS = ("get", "post", "put", "delete", "patch", "head", "options", "trace")
EXECUTABLE_HTTP_METHODS = ("get", "post", "put", "delete", "patch")

STRONG_READONLY_PREFIXES = (
    "get", "find", "query", "list", "search", "select", "load",
    "show", "count", "check", "is", "has", "have", "exist",
    "compare", "view", "fetch", "stat", "read",
)

STRONG_MUTATION_KEYWORDS = (
    "delete", "remove", "del", "save", "update", "create", "add", "insert",
    "submit", "send", "repeal", "cancel", "audit", "approve", "apply",
    "merge", "revert", "retry", "play", "trigger", "publish", "archive",
    "unarchive", "fork", "transfer", "upload", "import", "bind", "modify",
    "clear", "reset", "unlock", "lock", "stepback", "initbill", "logout",
    "sign_out", "signout", "login", "signin", "sign_in", "revoke",
    "disable", "enable", "execute", "destroy", "drop", "purge",
    "readall", "starall", "starchange", "markread",
)

KNOWN_SAFE_REST_NOUNS = {
    "user", "users", "me", "all", "constants", "roles", "announcements", "templates",
    "alerts", "user-alerts", "admin-alerts", "my-today", "my-today-closed", "pending",
    "overview", "global-today", "history", "summary", "export", "export-today",
    "attachment", "teams", "dashboard", "logs",
    "version", "projects", "groups", "issues", "merge_requests",
    "todos", "namespaces", "application", "deploy_keys", "notification_settings",
    "registry", "bulk_imports", "usage_data", "user_counts", "events", "branches",
    "commits", "tags", "releases", "pipelines", "jobs", "runners", "environments",
    "packages", "snippets", "wikis", "milestones", "labels", "boards", "epics",
    "members", "variables", "badges", "hooks", "keys", "gpg_keys", "emails",
    "custom_attributes", "statistics", "languages", "starrers", "forks",
}


def classify_safety(method: str, name_or_path: str, source: str) -> str:
    """Return 'read_only', 'write', or 'unknown'. Never defaults unknown operations to 'read_only'."""
    m = method.upper()
    lower = name_or_path.lower().split("?", 1)[0]
    segments = [s for s in lower.strip("/").split("/") if s and not (s.startswith("{") and s.endswith("}"))]
    tail = (segments[-1] if segments else lower).rsplit(".", 1)[-1].rsplit("=", 1)[-1]
    # Strip short plugin prefixes like c4/n6 when checking camelCase method names (e.g. c4findPayType, c4isCheck)
    stripped_tail = re.sub(r"^(?:c4|n6|cap4)_?", "", tail)

    # 1. Explicit mutation verbs always win (even if someone exposed them on GET or RPC)
    for kw in STRONG_MUTATION_KEYWORDS:
        if (
            tail == kw
            or stripped_tail.startswith(kw)
            or f"_{kw}" in tail
            or f"{kw}_" in tail
            or (kw in ("delete", "save", "update", "create", "submit", "delbill", "stepback", "batch_apply") and kw in tail)
        ):
            return "write"

    # 2. GraphQL Query root fields are read-only
    if source == "graphql_query":
        return "read_only"

    # 3. Non-GET REST methods are write operations
    if source in ("openapi", "js_static") and m in ("POST", "PUT", "DELETE", "PATCH"):
        return "write"

    # 4. RPC / Multiplexed plugin gateway methods require positive read-only evidence; else 'unknown'
    if source in ("seeyon_rpc", "multiplexed_json"):
        if (
            tail.startswith(STRONG_READONLY_PREFIXES)
            or stripped_tail.startswith(STRONG_READONLY_PREFIXES)
            or tail.endswith(("listjson", "calendarjson", "taskjson", "manhour"))
        ):
            return "read_only"
        return "unknown"

    # 5. OpenAPI declared GET operations (with no mutation verb in path tail)
    if source == "openapi" and m == "GET":
        return "read_only"

    # 6. Static JS-extracted GET candidates: require known resource noun or explicit read-only prefix; else 'unknown'
    if source == "js_static" and m == "GET":
        if tail in KNOWN_SAFE_REST_NOUNS:
            return "read_only"
        if tail.startswith(STRONG_READONLY_PREFIXES) or any(k in lower for k in ("/query/", "/stats/", "/config/")):
            return "read_only"
        return "unknown"

    return "unknown"


def _resolve_ref(doc: Dict[str, Any], schema: Any, depth: int = 0) -> Any:
    if depth > 6 or not isinstance(schema, dict):
        return schema
    if "$ref" in schema:
        ref = schema["$ref"]
        if isinstance(ref, str) and ref.startswith("#/"):
            cur: Any = doc
            for part in ref[2:].split("/"):
                part = part.replace("~1", "/").replace("~0", "~")
                if isinstance(cur, dict) and part in cur:
                    cur = cur[part]
                else:
                    return schema
            return _resolve_ref(doc, cur, depth + 1)
    out = {}
    for k, v in schema.items():
        if k == "properties" and isinstance(v, dict):
            out[k] = {pk: _resolve_ref(doc, pv, depth + 1) for pk, pv in v.items()}
        elif k in ("items", "additionalProperties") and isinstance(v, dict):
            out[k] = _resolve_ref(doc, v, depth + 1)
        elif k in ("anyOf", "oneOf", "allOf") and isinstance(v, list):
            out[k] = [_resolve_ref(doc, item, depth + 1) for item in v]
        else:
            out[k] = v
    return out


def _infer_json_shape(val: Any, depth: int = 0) -> Any:
    if depth > 3:
        return type(val).__name__
    if val is None:
        return "null"
    if isinstance(val, bool):
        return "boolean"
    if isinstance(val, int):
        return "integer"
    if isinstance(val, float):
        return "number"
    if isinstance(val, str):
        return "string"
    if isinstance(val, list):
        return ["unknown"] if not val else [_infer_json_shape(val[0], depth + 1)]
    if isinstance(val, dict):
        return {k: _infer_json_shape(v, depth + 1) for k, v in list(val.items())[:25]}
    return "unknown"


def _make_tool_name(method: str, path: str) -> str:
    clean = re.sub(r"^(?:api/(?:v\d+/)?|web/(?:admin/)?)", "", path.strip("/"))
    clean = re.sub(r"\{([^}]+)\}", r"by_\1", clean)
    clean = re.sub(r"[^a-zA-Z0-9]+", "_", clean).strip("_").lower()
    return f"{method.lower()}_{clean or 'root'}"


def _classify_domain(tool: Dict[str, Any]) -> str:
    """Automatically partition tools into clean, focused business domains."""
    proto = tool.get("protocol", "rest")
    path = (tool.get("path") or "").lower()
    name = (tool.get("name") or "").lower()
    tags = [str(t).lower() for t in (tool.get("tags") or []) if t]
    if tags:
        return re.sub(r"[^a-z0-9_]+", "_", tags[0]).strip("_") or "general"

    if proto == "graphql":
        return "graphql"

    if proto == "multiplexed_json":
        if "lexmisc4" in path or "budget" in name or "bill" in name:
            return "budget_c4"
        if "lexmisn6" in path or "asset" in name:
            return "asset_n6"
        if "lexmisciv" in path or "invoice" in name:
            return "invoice_civ"
        return "plugin_gateway"

    if proto == "seeyon_rpc":
        mgr = (tool.get("rpc_manager") or "").lower()
        if any(k in mgr for k in ("col", "affair", "workflow", "batch", "pending", "template")):
            return "collab"
        if any(k in mgr for k in ("budget", "c4", "loan", "credit", "cost", "case")):
            return "budget_c4"
        if any(k in mgr for k in ("cap4", "form", "report", "unflow", "relation")):
            return "cap4_forms"
        if any(k in mgr for k in ("asset", "material", "n6", "projectlib")):
            return "asset_n6"
        if any(k in mgr for k in ("org", "member", "address", "people", "dept", "portal", "login", "enum")):
            return "org_portal"
        if any(k in mgr for k in ("doc", "bul", "news", "knowledge", "govdoc", "edoc")):
            return "doc_news"
        if any(k in mgr for k in ("meeting", "calendar", "plan", "task")):
            return "meeting_schedule"
        return "rpc_other"

    stripped = re.sub(r"^/(?:seeyon/)?(?:api/(?:v\d+/)?|rest/|web/(?:admin/)?)?", "", path).strip("/")
    seg = stripped.split("/")[0] if stripped else "general"
    seg = re.sub(r"[^a-z0-9_]+", "_", seg).strip("_")
    if seg in ("login", "logout", "accounts", "bootstrap", "config", "home", "users", "user", "version", "secuuser", "frame"):
        return "auth_core"
    if seg in ("mailsend", "mailreceive", "mail"):
        return "mail"
    if seg in ("records", "lines", "firms"):
        return "records_firms"
    if seg in ("systems", "databases", "tables"):
        return "systems_schema"
    if seg == "mcp":
        return "mcp_api"
    return seg or "general"


def _extract_csrf_token(html: str) -> Optional[str]:
    m = re.search(r'<meta[^>]+name=["\']csrf-token["\'][^>]+content=["\']([^"\']+)["\']', html, re.I)
    if m:
        return m.group(1)
    m2 = re.search(r'<meta[^>]+content=["\']([^"\']+)["\'][^>]+name=["\']csrf-token["\']', html, re.I)
    return m2.group(1) if m2 else None


def _auto_login(
    client: httpx.Client,
    openapi_docs: List[Dict[str, Any]],
    username: str,
    password: str,
) -> Dict[str, Any]:
    if not username or not password:
        return {"type": "none"}

    # 1. Seeyon OA DES form fingerprint
    try:
        r_oa = client.get("/seeyon/main.do")
        m_seed = re.search(r"var\s+_SecuritySeed\s*=\s*['\"]([^'\"]+)['\"]", r_oa.text)
        if r_oa.status_code == 200 and m_seed:
            enc_pwd = cryptojs_des_encrypt(password, m_seed.group(1))
            r1 = client.post(
                "/seeyon/main.do?method=login",
                data={
                    "login_username": username,
                    "login_password": enc_pwd,
                    "login.timezone": "GMT+8:00",
                    "login_validatePwdStrength": "4",
                    "fontSize": "14",
                    "screenWidth": "1920",
                    "screenHeight": "1080",
                },
            )
            if r1.status_code == 200 and "login_form" not in r1.text:
                return {"type": "seeyon_des_form", "endpoint": "/seeyon/main.do?method=login"}
    except Exception:
        pass

    # 2. Standard JSON POST login
    login_candidates: List[str] = []
    for doc in openapi_docs:
        for p, methods in (doc.get("paths") or {}).items():
            if isinstance(methods, dict) and "post" in methods and any(
                k in p.lower() for k in ("login", "signin", "sign_in", "auth/token")
            ):
                if p not in login_candidates:
                    login_candidates.append(p)
    for fallback in ("/api/login", "/api/auth/login", "/login"):
        if fallback not in login_candidates:
            login_candidates.append(fallback)

    for lp in login_candidates:
        for payload in (
            {"username": username, "password": password},
            {"name": username, "password": password},
            {"account": username, "password": password},
        ):
            try:
                r = client.post(lp, json=payload)
                if r.status_code == 200 and (len(client.cookies) > 0 or "token" in r.text.lower()):
                    bearer_token: Optional[str] = None
                    try:
                        rj = r.json()
                        if isinstance(rj, dict):
                            tok = rj.get("access_token") or rj.get("token") or (
                                rj.get("data", {}).get("access_token") if isinstance(rj.get("data"), dict) else None
                            ) or (
                                rj.get("data", {}).get("token") if isinstance(rj.get("data"), dict) else None
                            )
                            if isinstance(tok, str) and tok.strip():
                                bearer_token = tok.strip()
                                client.headers["Authorization"] = f"Bearer {bearer_token}"
                    except Exception:
                        pass
                    return {
                        "type": "json_post",
                        "endpoint": lp,
                        "username_field": list(payload.keys())[0],
                        "password_field": "password",
                        "token_auth": "bearer" if bearer_token else "cookie",
                        "_captured_bearer_token": bearer_token,
                    }
            except Exception:
                continue

    # 3. HTML <form> / LDAP login with hidden CSRF token
    for sign_in_url in ("/users/sign_in", "/login", "/"):
        try:
            g0 = client.get(sign_in_url)
            if g0.status_code != 200 or "<form" not in g0.text.lower():
                continue
            forms = re.findall(r'(<form[^>]*action=["\']([^"\']+)["\'][^>]*>.*?</form>)', g0.text, re.I | re.S)
            ordered = sorted(forms, key=lambda x: (0 if "ldap" in x[1].lower() else 1))
            for fhtml, action in ordered:
                if "password" not in fhtml.lower():
                    continue
                tok_m = re.search(r'name=["\']authenticity_token["\']\s+value=["\']([^"\']+)["\']', fhtml)
                if not tok_m:
                    tok_m = re.search(r'value=["\']([^"\']+)["\']\s+name=["\']authenticity_token["\']', fhtml)
                is_ldap = "ldap" in action.lower()
                if is_ldap and tok_m:
                    form_data = {
                        "authenticity_token": tok_m.group(1),
                        "username": username,
                        "password": password,
                        "remember_me": "0",
                    }
                    u_field, p_field = "username", "password"
                else:
                    form_data = {}
                    for inp in re.finditer(r"<input\b([^>]+)>", fhtml, re.I):
                        attrs = inp.group(1)
                        nm = re.search(r'name=["\']([^"\']+)["\']', attrs, re.I)
                        if not nm:
                            continue
                        vm = re.search(r'value=["\']([^"\']*)["\']', attrs, re.I)
                        form_data[nm.group(1)] = vm.group(1) if vm else ""
                    u_field = next(
                        (k for k in form_data if any(w in k.lower() for w in ("user", "login", "account"))),
                        "username",
                    )
                    p_field = next((k for k in form_data if "pass" in k.lower()), "password")
                    form_data[u_field] = username
                    form_data[p_field] = password
                r_post = client.post(action, data=form_data)
                if r_post.status_code == 200 and "sign_in" not in str(r_post.url) and len(client.cookies) > 0:
                    return {
                        "type": "html_form",
                        "endpoint": action,
                        "username_field": u_field,
                        "password_field": p_field,
                    }
        except Exception:
            continue

    return {"type": "unknown"}


def _extract_multiplexed_gateway_ops(js_text: str, gateway_url: str) -> List[Dict[str, str]]:
    """Decompose multiplexed JSON dispatch calls (`managerName` + `methodName` + `methodnm`)."""
    ops: List[Dict[str, str]] = []
    seen: Set[str] = set()
    for mgr, mth in re.findall(
        r'["\']?managerName["\']?\s*:\s*["\']([A-Za-z0-9_]+)["\']\s*,\s*["\']?methodName["\']?\s*:\s*["\']([A-Za-z0-9_]+)["\']',
        js_text,
    ):
        if mth == "formPubMethod":
            continue
        key = f"{mgr}.{mth}"
        if key not in seen:
            seen.add(key)
            ops.append({"gateway": gateway_url, "manager": mgr, "method": mth, "sub_method": ""})

    for sub in re.findall(r'\.methodnm\s*=\s*["\']([A-Za-z0-9_]+)["\']', js_text):
        key = f"checkBillManager.formPubMethod.{sub}"
        if key not in seen:
            seen.add(key)
            ops.append({"gateway": gateway_url, "manager": "checkBillManager", "method": "formPubMethod", "sub_method": sub})
    return ops


def _normalize_template_route(raw_path: str, prefix: str = "") -> str:
    """Convert JS template routes (`/logs/${e}/audit`, `/projects/${encodeURIComponent(e)}`) to OpenAPI `{id}` paths."""
    p = raw_path.strip().split("?", 1)[0]
    if not p.startswith("/"):
        return ""
    if prefix and not p.startswith(prefix + "/") and p != prefix:
        p = prefix.rstrip("/") + p
    idx = 0

    def _repl(m: re.Match[str]) -> str:
        nonlocal idx
        expr = m.group(1)
        ident_m = re.findall(r"[A-Za-z_][A-Za-z0-9_]*", expr)
        cand = [x for x in ident_m if x not in ("encodeURIComponent", "String", "Number", "trim")]
        raw_name = cand[-1] if cand else ""
        if len(raw_name) <= 2:
            idx += 1
            return "{id}" if idx == 1 else f"{{param_{idx}}}"
        return "{" + raw_name + "}"

    p = re.sub(r"\$\{([^}]+)\}", _repl, p)
    p = p.replace(":version", "v4")
    if p.startswith("/rest/"):
        p = f"/seeyon{p}"
    return p


def _extract_js_routes_with_methods(js_text: str) -> Tuple[Dict[str, Set[str]], Dict[Tuple[str, str], Dict[str, Any]]]:
    """Fallback unquoted URL literal scanner for Webpack string tables (`/api/v4/...` & `/seeyon/rest/...`); primary JS extraction runs in `JsAstAnalyzer`."""
    route_methods: Dict[str, Set[str]] = {}
    route_hints: Dict[Tuple[str, str], Dict[str, Any]] = {}

    for m in re.findall(r'/api/(?:v\d+|:version)/[A-Za-z0-9_/\-\:\{\}]+', js_text):
        p = m.replace(":version", "v4")
        if p not in route_methods:
            tail = p.rstrip("/").rsplit("/", 1)[-1].lower()
            inferred = "POST" if tail in ("apply", "batch_apply", "merge", "Cancel", "retry", "play", "fork", "archive", "unarchive") else "GET"
            route_methods.setdefault(p, set()).add(inferred)

    r_oa_rest, _, _, _ = extract_js_endpoints(js_text)
    for p in r_oa_rest:
        full_p = p if p.startswith("/seeyon") else f"/seeyon{p}"
        if full_p not in route_methods:
            tail = full_p.rstrip("/").rsplit("/", 1)[-1].lower()
            inferred = "POST" if any(k in tail for k in ("save", "calculate", "delete", "create", "update")) else "GET"
            route_methods.setdefault(full_p, set()).add(inferred)

    return route_methods, route_hints


def _extract_rpc_call_hints(js_text: str) -> Dict[str, Dict[str, Any]]:
    """Extract observed positional argument hints from JS `callBackendMethod` & `new xxxManager().method(...)` calls."""
    hints: Dict[str, Dict[str, Any]] = {}
    for mgr, mth, arg_blob in re.findall(
        r'callBackendMethod\s*\(\s*["\']([A-Za-z0-9_]+)["\']\s*,\s*["\']([A-Za-z0-9_]+)["\']\s*(?:,\s*([^\)]{1,160}))?\)',
        js_text,
    ):
        key = f"{mgr}.{mth}".lower()
        parts = [x.strip() for x in (arg_blob or "").split(",") if x.strip() and "function" not in x]
        hints[key] = {"observed_arity": len(parts), "raw_arg_exprs": parts[:5]}
    return hints


def _parse_openapi_response(resp: httpx.Response) -> Optional[Dict[str, Any]]:
    try:
        d = resp.json()
    except Exception:
        try:
            import yaml
            d = yaml.safe_load(resp.text)
        except Exception:
            return None
    if isinstance(d, dict) and ("openapi" in d or "swagger" in d):
        return d
    return None


def _merge_openapi_parameters(
    doc: Dict[str, Any],
    path_params_raw: List[Any],
    op_params_raw: List[Any],
) -> List[Dict[str, Any]]:
    """Merge OpenAPI path-level and operation-level parameters; operation overrides path by `(name, in)`."""
    merged: Dict[Tuple[str, str], Dict[str, Any]] = {}
    order: List[Tuple[str, str]] = []

    for raw in list(path_params_raw or []) + list(op_params_raw or []):
        p = _resolve_ref(doc, raw)
        if not isinstance(p, dict):
            continue
        pname = p.get("name")
        pin = p.get("in", "query")
        if not pname:
            continue
        key = (str(pname), str(pin))
        if key not in merged:
            order.append(key)
        merged[key] = p

    return [merged[k] for k in order]


def discover_site_spec(
    *,
    site_name: str,
    base_url: str,
    username: str = "",
    password: str = "",
    verify_ssl: bool = True,
    ca_bundle: str = "",
    sample_readonly_outputs: bool = True,
    baseline_operations: Optional[int] = None,
    follow_sso: bool = True,
    enable_headless_cdp: Optional[bool] = None,
    _sso_bootstrap_url: str = "",
    _sso_auth_meta: Optional[Dict[str, Any]] = None,
) -> Path:
    t0 = time.time()
    base_url = base_url.rstrip("/")
    SPECS_DIR.mkdir(parents=True, exist_ok=True)
    SESSION_DIR.mkdir(parents=True, exist_ok=True)
    site_dir = SPECS_DIR / site_name

    # Preserve existing manual revisions if `specs/<site>/_overrides.json` exists (P2-3)
    overrides_path = site_dir / "_overrides.json"
    overrides_data: Dict[str, Any] = {}
    if overrides_path.exists():
        try:
            overrides_data = json.loads(overrides_path.read_text(encoding="utf-8"))
        except Exception:
            overrides_data = {}

    if ca_bundle:
        p_ca = Path(ca_bundle)
        tls_verify: bool | ssl.SSLContext = (
            ssl.create_default_context(capath=str(p_ca))
            if p_ca.is_dir()
            else ssl.create_default_context(cafile=str(p_ca))
        )
    else:
        tls_verify = bool(verify_ssl)

    identified_ops_total = 0
    skipped_operations: List[Dict[str, str]] = []
    openapi_sources_report: List[Dict[str, Any]] = []

    with httpx.Client(
        base_url=base_url,
        verify=tls_verify,
        follow_redirects=True,
        timeout=20.0,
        headers={
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
        },
    ) as client:
        # 1. Pre-check public OpenAPI specs, then auto-login (or exchange federated SSO ticket)
        std_pre = probe_standard_specs(client)
        pre_docs: List[Dict[str, Any]] = []
        for spec_url in std_pre["openapi_specs"]:
            try:
                d = _parse_openapi_response(client.get(spec_url))
                if d is not None:
                    pre_docs.append(d)
            except Exception:
                continue

        landing_html = ""
        landing_url = base_url + "/"
        if _sso_bootstrap_url:
            auth_config = dict(_sso_auth_meta or {"type": "federated_sso_302"})
            try:
                client.cookies.clear()
                r_sso = client.get(_sso_bootstrap_url)
                if r_sso.status_code == 200:
                    landing_html = r_sso.text
                    landing_url = str(r_sso.url)
            except Exception:
                pass
        else:
            auth_config = _auto_login(client, pre_docs, username, password)

        captured_bearer_token = auth_config.pop("_captured_bearer_token", None) if isinstance(auth_config, dict) else None
        save_client_cookies(site_name, client.cookies, SESSION_DIR)

        # Capture post-login CSRF token, Bearer token, & landing HTML
        csrf_token = _extract_csrf_token(landing_html) if landing_html else None
        if not landing_html:
            try:
                r_home = client.get("/")
                if r_home.status_code == 200:
                    landing_html = r_home.text
                    landing_url = str(r_home.url)
                    csrf_token = _extract_csrf_token(r_home.text)
            except Exception:
                pass
        (SESSION_DIR / f"{site_name}_meta.json").write_text(
            json.dumps({"csrf_token": csrf_token, "bearer_token": captured_bearer_token}, indent=2),
            encoding="utf-8",
        )

        # 2. Post-auth standard OpenAPI (ALL discovered documents!) & GraphQL Introspection (P1-4)
        std = probe_standard_specs(client)
        all_spec_urls: List[str] = []
        for u in list(std_pre["openapi_specs"]) + list(std["openapi_specs"]):
            if u not in all_spec_urls:
                all_spec_urls.append(u)

        openapi_docs: List[Tuple[str, Dict[str, Any]]] = []
        for spec_url in all_spec_urls:
            try:
                doc = _parse_openapi_response(client.get(spec_url))
                if doc is not None:
                    openapi_docs.append((spec_url, doc))
                else:
                    openapi_sources_report.append({"source": spec_url, "adopted": False, "reason": "not_openapi_doc"})
            except Exception as exc:
                openapi_sources_report.append({"source": spec_url, "adopted": False, "reason": f"fetch_error: {exc}"})

        tools: List[Dict[str, Any]] = []
        used_names: Set[str] = set()
        covered_method_paths: Set[Tuple[str, str]] = set()
        multiplexed_gateways: Set[str] = set()

        # 3. OpenAPI 3.x / Swagger 2.0 operations -> full merged Input & Output Schemas (honoring `servers[0].url` / `basePath`!)
        for spec_url, openapi_doc in openapi_docs:
            doc_adopted = 0
            doc_skipped = 0
            doc_base_prefix = ""
            if isinstance(openapi_doc.get("basePath"), str):
                bp = openapi_doc["basePath"].strip()
                if bp and bp != "/":
                    doc_base_prefix = "/" + bp.strip("/")
            elif isinstance(openapi_doc.get("servers"), list) and openapi_doc["servers"]:
                srv0 = openapi_doc["servers"][0]
                if isinstance(srv0, dict) and isinstance(srv0.get("url"), str):
                    su = srv0["url"].strip()
                    if su.startswith(("http://", "https://")):
                        su_path = urllib.parse.urlparse(su).path.strip("/")
                        if su_path:
                            doc_base_prefix = "/" + su_path
                    elif su.startswith("/") and su != "/":
                        doc_base_prefix = "/" + su.strip("/")

            for raw_path, raw_path_item in sorted((openapi_doc.get("paths") or {}).items()):
                if doc_base_prefix and not raw_path.startswith(doc_base_prefix + "/") and raw_path != doc_base_prefix:
                    path = f"{doc_base_prefix}/{raw_path.lstrip('/')}"
                else:
                    path = raw_path
                path_item = _resolve_ref(openapi_doc, raw_path_item)
                if not isinstance(path_item, dict):
                    continue
                path_level_params = path_item.get("parameters") or []

                for key_lower, op in path_item.items():
                    ml = key_lower.lower()
                    if ml not in ALL_HTTP_METHODS:
                        continue
                    identified_ops_total += 1
                    if ml not in EXECUTABLE_HTTP_METHODS:
                        doc_skipped += 1
                        skipped_operations.append(
                            {
                                "source": spec_url,
                                "method": ml.upper(),
                                "path": path,
                                "reason": f"unsupported_http_method_{ml}",
                            }
                        )
                        continue
                    if not isinstance(op, dict):
                        continue

                    op_key = (ml.upper(), path)
                    if op_key in covered_method_paths:
                        doc_skipped += 1
                        skipped_operations.append(
                            {
                                "source": spec_url,
                                "method": ml.upper(),
                                "path": path,
                                "reason": "duplicate_operation_across_specs",
                            }
                        )
                        continue
                    covered_method_paths.add(op_key)
                    doc_adopted += 1

                    tname = _make_tool_name(ml, path)
                    if tname in used_names:
                        tname = f"{tname}_{len(used_names)}"
                    used_names.add(tname)

                    props: Dict[str, Any] = {}
                    required: List[str] = []
                    param_locations: Dict[str, str] = {}

                    merged_params = _merge_openapi_parameters(openapi_doc, path_level_params, op.get("parameters") or [])
                    for p in merged_params:
                        pname = p["name"]
                        pin = p.get("in", "query")
                        pschema = _resolve_ref(openapi_doc, p.get("schema") or {"type": "string"})
                        props[pname] = {
                            **pschema,
                            "description": p.get("description") or f"{pin} parameter `{pname}`",
                        }
                        param_locations[pname] = pin
                        if p.get("required") or pin == "path":
                            if pname not in required:
                                required.append(pname)

                    request_content_type: Optional[str] = None
                    execution_support = "supported"
                    unsupported_reason: Optional[str] = None

                    req_body = _resolve_ref(openapi_doc, op.get("requestBody"))
                    if isinstance(req_body, dict):
                        content_map = req_body.get("content") or {}
                        chosen_ct = None
                        chosen_media = None
                        for candidate_ct in (
                            "application/json",
                            "application/x-www-form-urlencoded",
                        ):
                            if candidate_ct in content_map:
                                chosen_ct = candidate_ct
                                chosen_media = content_map[candidate_ct]
                                break
                        if chosen_ct is None:
                            for ct_key, ct_val in content_map.items():
                                if "json" in ct_key.lower():
                                    chosen_ct = "application/json"
                                    chosen_media = ct_val
                                    break
                        if chosen_ct is None and content_map:
                            raw_ct, chosen_media = next(iter(content_map.items()))
                            request_content_type = raw_ct
                            execution_support = "unsupported_content_type"
                            unsupported_reason = f"Request body media type '{raw_ct}' requires non-JSON/form encoder"
                        else:
                            request_content_type = chosen_ct

                        if isinstance(chosen_media, dict) and "schema" in chosen_media:
                            body_schema = _resolve_ref(openapi_doc, chosen_media["schema"])
                            if isinstance(body_schema, dict) and isinstance(body_schema.get("properties"), dict) and "body" not in props:
                                for bpk, bpv in body_schema["properties"].items():
                                    props[bpk] = bpv
                                    param_locations[bpk] = "body"
                                for br in body_schema.get("required") or []:
                                    if br not in required:
                                        required.append(br)
                            else:
                                props["body"] = body_schema or {"type": "object"}
                                param_locations["body"] = "body_raw"
                                if req_body.get("required") and "body" not in required:
                                    required.append("body")

                    output_schema = None
                    resps = op.get("responses") or {}
                    ok_resp = resps.get("200") or resps.get("201")
                    if isinstance(ok_resp, dict):
                        ok_resp = _resolve_ref(openapi_doc, ok_resp)
                        rjson = (ok_resp.get("content") or {}).get("application/json")
                        if isinstance(rjson, dict) and "schema" in rjson:
                            output_schema = _resolve_ref(openapi_doc, rjson["schema"])

                    safety = classify_safety(ml.upper(), path, source="openapi")
                    is_ro = safety == "read_only"
                    observed_output_shape = None
                    verification_status = "unsupported" if execution_support != "supported" else "not_tested"

                    if (
                        sample_readonly_outputs
                        and execution_support == "supported"
                        and is_ro
                        and not required
                        and "{" not in path
                    ):
                        try:
                            rs = client.get(path)
                            if sample_succeeded(rs):
                                verification_status = "verified_ok"
                                if "json" in (rs.headers.get("content-type") or "").lower():
                                    observed_output_shape = _infer_json_shape(rs.json())
                            else:
                                verification_status = "verified_failed"
                        except Exception:
                            verification_status = "verified_failed"

                    tier = (
                        "unsupported"
                        if execution_support != "supported"
                        else ("verified" if verification_status == "verified_ok" else "schema_defined")
                    )

                    tools.append(
                        {
                            "name": tname,
                            "protocol": "rest",
                            "source": f"openapi:{spec_url}",
                            "method": ml.upper(),
                            "path": path,
                            "tags": op.get("tags") or [],
                            "summary": op.get("summary") or op.get("operationId") or f"{ml.upper()} {path}",
                            "safety": safety,
                            "read_only": is_ro,
                            "tier": tier,
                            "verification_status": verification_status,
                            "execution_support": execution_support,
                            "unsupported_reason": unsupported_reason,
                            "request_content_type": request_content_type,
                            "param_locations": param_locations,
                            "input_schema": {"type": "object", "properties": props, "required": required},
                            "output_schema": output_schema,
                            "observed_output_shape": observed_output_shape,
                        }
                    )
            openapi_sources_report.append(
                {"source": spec_url, "adopted": True, "operations_generated": doc_adopted, "operations_skipped": doc_skipped}
            )

        # 4. GraphQL Query operations
        gql = std["graphql"]
        if gql.get("endpoint"):
            for qf in gql.get("queries") or []:
                identified_ops_total += 1
                tname = f"gql_query_{qf['name']}"
                if tname in used_names:
                    continue
                used_names.add(tname)
                props = {a: {"type": "string", "description": f"GraphQL argument `{a}`"} for a in qf.get("args") or []}
                props["_selection"] = {"type": "string", "description": "GraphQL selection fields (e.g. 'id username name')"}
                tools.append(
                    {
                        "name": tname,
                        "protocol": "graphql",
                        "source": f"graphql:{gql['endpoint']}",
                        "method": "POST",
                        "path": gql["endpoint"],
                        "graphql_field": qf["name"],
                        "summary": qf.get("description") or f"GraphQL Query `{qf['name']}`",
                        "safety": "read_only",
                        "read_only": True,
                        "tier": "schema_defined",
                        "verification_status": "not_tested",
                        "execution_support": "supported",
                        "unsupported_reason": None,
                        "request_content_type": "application/json",
                        "param_locations": {a: "graphql_arg" for a in qf.get("args") or []},
                        "input_schema": {"type": "object", "properties": props, "required": []},
                        "output_schema": None,
                        "observed_output_shape": None,
                    }
                )

        # 5. Layer 2 (Compiler-Grade `tree-sitter-javascript` AST Dataflow) + Layer 3 (Headless Chromium CDP Passive Network Capture)
        multiplexed_ops_count = 0
        js_assets: Set[str] = set()
        js_route_methods: Dict[str, Set[str]] = {}
        js_route_hints: Dict[Tuple[str, str], Dict[str, Any]] = {}
        dyn_rpc_urls: Set[str] = set()
        rpc_call_hints: Dict[str, Dict[str, Any]] = {}
        ast_analyzer = JsAstAnalyzer(base_url)

        if landing_html:
            for s in re.findall(r'src=["\']([^"\']+\.js[^"\']*)["\']', landing_html):
                if any(skip in s.lower() for skip in ("monaco", "echarts", "jquery", "polyfill", "vendor")):
                    continue
                full_js = urllib.parse.urljoin(landing_url, s)
                if full_js.startswith(base_url):
                    js_assets.add(full_js)

        probe_entries = (
            "/explore/projects",
            "/dashboard/projects",
            "/dashboard/issues",
            "/seeyon/main.do?method=main",
            "/seeyon/common/cap4/extend/zmc4/c4cap4content.js",
            "/seeyon/common/cap4/extend/zmc4/lexmisc4api.js",
        ) if landing_html else (
            "/",
            "/explore/projects",
            "/dashboard/projects",
            "/dashboard/issues",
            "/seeyon/main.do?method=main",
            "/seeyon/common/cap4/extend/zmc4/c4cap4content.js",
            "/seeyon/common/cap4/extend/zmc4/lexmisc4api.js",
        )
        for entry_p in probe_entries:
            try:
                re_p = client.get(entry_p)
                if re_p.status_code != 200:
                    continue
                if entry_p.endswith(".js"):
                    js_assets.add(str(re_p.url))
                    continue
                for s in re.findall(r'src=["\']([^"\']+\.js[^"\']*)["\']', re_p.text):
                    if any(skip in s.lower() for skip in ("monaco", "echarts", "jquery", "polyfill", "vendor")):
                        continue
                    full_js = urllib.parse.urljoin(str(re_p.url), s)
                    if full_js.startswith(base_url):
                        js_assets.add(full_js)
            except Exception:
                continue

        def _drain_js_queue(seed_urls: List[str], max_scripts: int = 65) -> None:
            nonlocal multiplexed_ops_count, identified_ops_total
            q = [u for u in seed_urls if u not in scanned_js_urls]
            while q and len(scanned_js_urls) < max_scripts:
                js_u = q.pop(0)
                if js_u in scanned_js_urls:
                    continue
                scanned_js_urls.add(js_u)
                try:
                    r_js = client.get(js_u)
                    if r_js.status_code != 200 or "html" in (r_js.headers.get("content-type") or "").lower()[:30]:
                        continue
                    txt = r_js.text

                    # Run L2 `tree-sitter-javascript` AST compiler pass (imports, chunks, Axios/fetch/jQuery/XHR, SPA routes)
                    ast_analyzer.analyze_script(txt, js_u)
                    for discovered_chunk in sorted(ast_analyzer.chunk_urls):
                        if discovered_chunk not in scanned_js_urls and discovered_chunk not in q:
                            if not any(skip in discovered_chunk.lower() for skip in ("monaco", "echarts", "jquery", "polyfill", "vendor")):
                                q.append(discovered_chunk)

                    # Merge AST endpoints into unified IR route & schema map
                    for (ast_m, ast_p), ast_rec in ast_analyzer.endpoints.items():
                        js_route_methods.setdefault(ast_p, set()).add(ast_m)
                        cur_h = js_route_hints.setdefault(
                            (ast_m, ast_p),
                            {"body_fields": [], "query_fields": [], "multipart_fields": [], "source": ast_rec.source_kind},
                        )
                        for qf in ast_rec.query_fields:
                            if qf not in cur_h["query_fields"]:
                                cur_h["query_fields"].append(qf)
                        for bf in ast_rec.body_fields:
                            if bf not in cur_h["body_fields"]:
                                cur_h["body_fields"].append(bf)
                        for mf in ast_rec.multipart_fields:
                            if mf not in cur_h["multipart_fields"]:
                                cur_h["multipart_fields"].append(mf)
                        if ast_rec.accepts_json_object:
                            cur_h["accepts_json_object"] = True
                        if ast_rec.request_content_type:
                            cur_h["request_content_type"] = ast_rec.request_content_type

                    # Also run legacy Seeyon/Babel concat & RPC gateway extractors
                    extracted_routes, extracted_hints = _extract_js_routes_with_methods(txt)
                    for route_p, mset in extracted_routes.items():
                        js_route_methods.setdefault(route_p, set()).update(mset)
                    for hk, hv in extracted_hints.items():
                        cur_h = js_route_hints.setdefault(hk, {"body_fields": [], "query_fields": [], "multipart_fields": []})
                        for fld_group in ("body_fields", "query_fields", "multipart_fields"):
                            for fv in hv.get(fld_group) or []:
                                if fv not in cur_h[fld_group]:
                                    cur_h[fld_group].append(fv)
                        if hv.get("accepts_json_object"):
                            cur_h["accepts_json_object"] = True

                    _, _, _, r_dyn = extract_js_endpoints(txt)
                    dyn_rpc_urls |= r_dyn
                    rpc_call_hints.update(_extract_rpc_call_hints(txt))
                    for gs in re.findall(r'getScript\s*\(\s*["\']([^"\']+ajax\.do\?managerName=[^"\']+)["\']', txt):
                        dyn_rpc_urls.add(gs)

                    if "/rest/lexmisc4/api" in txt or "LexmisC4API.callService" in txt:
                        gw_path = "/seeyon/rest/lexmisc4/api"
                        multiplexed_gateways.add(gw_path)
                        for op in _extract_multiplexed_gateway_ops(txt, gw_path):
                            identified_ops_total += 1
                            sub_slug = f"_{op['sub_method']}" if op["sub_method"] else ""
                            tname = f"c4_{op['manager']}_{op['method']}{sub_slug}".lower()
                            if tname in used_names:
                                continue
                            used_names.add(tname)
                            safety = classify_safety("POST", op["sub_method"] or op["method"], source="multiplexed_json")
                            is_ro = safety == "read_only"
                            multiplexed_ops_count += 1
                            tools.append(
                                {
                                    "name": tname,
                                    "protocol": "multiplexed_json",
                                    "source": f"js_gateway:{gw_path}",
                                    "method": "POST",
                                    "path": op["gateway"],
                                    "dispatch": op,
                                    "summary": f"Lexmis C4 Gateway `{op['manager']}.{op['method']}"
                                    + (f"({op['sub_method']})" if op["sub_method"] else "")
                                    + "`",
                                    "safety": safety,
                                    "read_only": is_ro,
                                    "tier": "candidate",
                                    "verification_status": "not_tested",
                                    "execution_support": "supported",
                                    "unsupported_reason": None,
                                    "request_content_type": "application/json",
                                    "param_locations": {"params": "body"},
                                    "input_schema": {
                                        "type": "object",
                                        "properties": {
                                            "params": {"type": "object", "description": "JSON params dict for this plugin operation"}
                                        },
                                        "required": [],
                                    },
                                    "output_schema": None,
                                    "observed_output_shape": None,
                                }
                            )
                except Exception:
                    continue

        scanned_js_urls: Set[str] = set()
        # Scan inline `<script>` AND developer documentation `<code>`/`<pre>` JS snippets on landing HTML via AST!
        if landing_html:
            inline_blocks: List[str] = re.findall(r"<script\b[^>]*>(.*?)</script>", landing_html, flags=re.I | re.S)
            for code_html in re.findall(r"<(?:pre|code)\b[^>]*>(.*?)</(?:pre|code)>", landing_html, flags=re.I | re.S):
                plain_code = re.sub(r"<[^>]+>", "", code_html)
                plain_code = (
                    plain_code.replace("&quot;", '"')
                    .replace("&#39;", "'")
                    .replace("&#x27;", "'")
                    .replace("&amp;", "&")
                )
                if any(k in plain_code for k in ("fetch(", "axios.", "$.ajax", "XMLHttpRequest")):
                    inline_blocks.append(plain_code)
                # Also parse explicit REST route documentation tables/lines like `GET /posts/1/comments` or `DELETE /posts/1`
                for doc_m, doc_p in re.findall(
                    r"\b(GET|POST|PUT|PATCH|DELETE)\s*(/[A-Za-z0-9_/\-\:\{\}\?=&]+)",
                    plain_code,
                ):
                    from .headless_cdp import _generalize_runtime_path
                    parsed_dp = urllib.parse.urlparse(doc_p)
                    norm_dp, _ = _generalize_runtime_path(parsed_dp.path)
                    if not norm_dp.lower().startswith("/cdn-cgi/") and len(norm_dp) > 1:
                        js_route_methods.setdefault(norm_dp, set()).add(doc_m.upper())
                        q_ks = [k for k, _ in urllib.parse.parse_qsl(parsed_dp.query, keep_blank_values=True)]
                        if q_ks:
                            cur_h = js_route_hints.setdefault(
                                (doc_m.upper(), norm_dp),
                                {"body_fields": [], "query_fields": [], "multipart_fields": [], "source": "html_doc_route"},
                            )
                            for qk in q_ks:
                                if qk not in cur_h["query_fields"]:
                                    cur_h["query_fields"].append(qk)

            for inline_js in inline_blocks:
                if len(inline_js.strip()) > 15 and not inline_js.lstrip().startswith("{"):
                    ast_analyzer.analyze_script(inline_js, landing_url)
                    for (ast_m, ast_p), ast_rec in ast_analyzer.endpoints.items():
                        js_route_methods.setdefault(ast_p, set()).add(ast_m)
                        cur_h = js_route_hints.setdefault(
                            (ast_m, ast_p),
                            {
                                "body_fields": [],
                                "query_fields": [],
                                "multipart_fields": [],
                                "source": ast_rec.source_kind,
                            },
                        )
                        for qf in ast_rec.query_fields:
                            if qf not in cur_h["query_fields"]:
                                cur_h["query_fields"].append(qf)
                        for bf in ast_rec.body_fields:
                            if bf not in cur_h["body_fields"]:
                                cur_h["body_fields"].append(bf)
                        for mf in ast_rec.multipart_fields:
                            if mf not in cur_h["multipart_fields"]:
                                cur_h["multipart_fields"].append(mf)
                        if ast_rec.accepts_json_object:
                            cur_h["accepts_json_object"] = True
                        if ast_rec.request_content_type:
                            cur_h["request_content_type"] = ast_rec.request_content_type

        _drain_js_queue(list(sorted(js_assets)))

        # Propagate query fields from sibling base paths to `/export` URL builders (e.g. `/api/logs/history` -> `/api/logs/history/export`)
        for (hm, hp), hmeta in list(js_route_hints.items()):
            if hm == "GET" and hp.endswith("/export") and not hmeta.get("query_fields"):
                parent_p = hp[: -len("/export")]
                parent_h = js_route_hints.get(("GET", parent_p))
                if parent_h and parent_h.get("query_fields"):
                    hmeta["query_fields"] = list(parent_h["query_fields"])

        # 5a-CDP. Layer 3: Headless Chromium V8 + CDP Passive Network Recorder & Zero-Mutation Firewall
        parsed_host = (urllib.parse.urlparse(base_url).hostname or "").lower()
        is_loopback = parsed_host in ("127.0.0.1", "localhost", "::1")
        should_run_cdp = (
            enable_headless_cdp
            if enable_headless_cdp is not None
            else (
                not is_loopback
                and (
                    (bool(username and password) and auth_config.get("type") == "unknown")
                    or (not openapi_docs and not std["graphql"].get("endpoint"))
                )
            )
        )
        cdp_report = CdpCaptureReport()
        if should_run_cdp:
            seed_cks = [
                {"name": str(c.name), "value": str(c.value), "domain": str(c.domain or ""), "path": str(c.path or "/")}
                for c in client.cookies.jar
            ]
            cdp_report = run_headless_cdp_capture(
                base_url=base_url,
                username=username,
                password=password,
                verify_ssl=bool(verify_ssl) and not bool(ca_bundle),
                seed_cookies=seed_cks,
                seed_bearer_token=captured_bearer_token,
                candidate_spa_routes=sorted(ast_analyzer.spa_routes),
            )
            if cdp_report.available:
                # Adopt browser-captured cookies / Bearer token / CSRF headers if protocol login hadn't captured them
                if cdp_report.captured_cookies and len(client.cookies.jar) == 0:
                    for ck in cdp_report.captured_cookies:
                        if ck.get("name"):
                            client.cookies.set(ck["name"], ck["value"], domain=ck.get("domain") or "", path=ck.get("path") or "/")
                    save_client_cookies(site_name, client.cookies, SESSION_DIR)
                    if auth_config.get("type") == "unknown" and cdp_report.login_performed:
                        auth_config = {"type": "headless_v8_login"}
                if cdp_report.captured_bearer_token and not captured_bearer_token:
                    captured_bearer_token = cdp_report.captured_bearer_token
                    client.headers["Authorization"] = f"Bearer {captured_bearer_token}"
                    if auth_config.get("type") == "unknown":
                        auth_config = {"type": "headless_v8_bearer"}
                for hk, hv in cdp_report.captured_auth_headers.items():
                    if hk.lower() == "x-csrf-token" and not csrf_token:
                        csrf_token = hv
                        client.headers["X-CSRF-Token"] = hv
                (SESSION_DIR / f"{site_name}_meta.json").write_text(
                    json.dumps({"csrf_token": csrf_token, "bearer_token": captured_bearer_token}, indent=2),
                    encoding="utf-8",
                )
                if cdp_report.final_html and len(cdp_report.final_html) > len(landing_html):
                    landing_html = cdp_report.final_html
                    landing_url = cdp_report.final_url or landing_url

                # Run L2 AST analysis on any newly loaded runtime JS chunks observed by CDP!
                new_cdp_scripts = [
                    su for su in sorted(cdp_report.loaded_script_urls)
                    if su not in scanned_js_urls and not any(skip in su.lower() for skip in ("monaco", "echarts", "jquery", "polyfill", "vendor"))
                ]
                if new_cdp_scripts:
                    _drain_js_queue(new_cdp_scripts, max_scripts=85)

                # Fuse live CDP XHR/Fetch traffic into unified route & schema hints!
                for (cm, cp), ccall in cdp_report.captured_calls.items():
                    # If AST already discovered a named parameter path matching the generalized CDP path (e.g. `/projects/{name}` vs `/projects/{id}`), keep AST's richer path
                    js_route_methods.setdefault(cp, set()).add(cm)
                    cur_h = js_route_hints.setdefault(
                        (cm, cp),
                        {"body_fields": [], "query_fields": [], "multipart_fields": [], "source": "cdp_network"},
                    )
                    for qk in ccall.query_params:
                        if qk not in cur_h["query_fields"]:
                            cur_h["query_fields"].append(qk)
                    if isinstance(ccall.request_body_sample, dict):
                        for bk in ccall.request_body_sample:
                            if bk not in cur_h["body_fields"]:
                                cur_h["body_fields"].append(bk)
                    if ccall.request_content_type and not cur_h.get("request_content_type"):
                        cur_h["request_content_type"] = ccall.request_content_type
                    if ccall.response_status and 200 <= ccall.response_status < 300:
                        cur_h["cdp_verified_ok"] = True
                        if ccall.response_json_sample is not None:
                            cur_h["cdp_output_shape"] = _infer_json_shape(ccall.response_json_sample)

        # 5b. Generic Multi-Page HTML / SSR Form+Table / jQuery AJAX & Autocomplete crawl
        mp_tools = crawl_multipage_html_and_jquery(
            client=client,
            base_url=base_url,
            classify_safety_fn=classify_safety,
            make_tool_name_fn=_make_tool_name,
            landing_html=landing_html,
            landing_url=landing_url,
            sample_readonly_outputs=sample_readonly_outputs,
        )
        for mpt in mp_tools:
            mp_key = (mpt["method"], mpt["path"])
            if mp_key in covered_method_paths or mpt["path"] in multiplexed_gateways:
                continue
            covered_method_paths.add(mp_key)
            identified_ops_total += 1
            tname = mpt["name"]
            if tname in used_names:
                tname = f"{tname}_{len(used_names)}"
                mpt["name"] = tname
            used_names.add(tname)
            tools.append(mpt)

        if any(p.startswith("/api/v4/") for p in js_route_methods):
            for std_gl in ("/api/v4/user", "/api/v4/version", "/api/v4/projects", "/api/v4/groups", "/api/v4/issues", "/api/v4/merge_requests", "/api/v4/todos"):
                js_route_methods.setdefault(std_gl, set()).add("GET")

        for p in sorted(js_route_methods):
            if p in multiplexed_gateways:
                continue
            norm_p = re.sub(r":([A-Za-z_][A-Za-z0-9_]*)", r"{\1}", p)
            path_params = re.findall(r"\{([A-Za-z0-9_]+)\}", norm_p)
            for http_m in sorted(js_route_methods[p]):
                if (http_m, norm_p) in covered_method_paths:
                    continue
                covered_method_paths.add((http_m, norm_p))
                identified_ops_total += 1

                tname = _make_tool_name(http_m.lower(), norm_p)
                if tname in used_names:
                    continue
                used_names.add(tname)

                safety = classify_safety(http_m, norm_p, source="js_static")
                is_ro = safety == "read_only"

                hint_meta = js_route_hints.get((http_m, norm_p)) or js_route_hints.get((http_m, p)) or {}
                props: Dict[str, Any] = {pp: {"type": "string", "description": f"path parameter `{pp}`"} for pp in path_params}
                param_locs: Dict[str, str] = {pp: "path" for pp in path_params}
                req_fields: List[str] = list(path_params)

                for qf in hint_meta.get("query_fields") or []:
                    if qf not in props:
                        props[qf] = {"type": "string", "description": f"query parameter `{qf}`"}
                        param_locs[qf] = "query"

                execution_support = "supported"
                unsupported_reason: Optional[str] = None
                request_ct: Optional[str] = "application/json" if http_m != "GET" else None

                if hint_meta.get("multipart_fields"):
                    request_ct = "multipart/form-data"
                    execution_support = "unsupported_content_type"
                    unsupported_reason = "Request body media type 'multipart/form-data' requires binary FormData upload encoder"
                    for mf in hint_meta["multipart_fields"]:
                        if mf not in props:
                            props[mf] = {"type": "string", "description": f"multipart file/field `{mf}`"}
                            param_locs[mf] = "body"
                            req_fields.append(mf)
                elif http_m != "GET":
                    if hint_meta.get("body_fields"):
                        for bf in hint_meta["body_fields"]:
                            if bf not in props:
                                bf_type = "boolean" if bf.startswith(("is_", "has_")) else "string"
                                props[bf] = {"type": bf_type, "description": f"JSON body field `{bf}`"}
                                param_locs[bf] = "body"
                                req_fields.append(bf)
                    elif hint_meta.get("accepts_json_object") and http_m in ("POST", "PUT", "PATCH"):
                        props["body"] = {"type": "object", "description": f"JSON request payload object for `{http_m} {norm_p}`"}
                        param_locs["body"] = "body_raw"
                        req_fields.append("body")

                if http_m == "GET" and is_ro and not path_params and norm_p.startswith("/api/v4/"):
                    props["per_page"] = {"type": "integer", "description": "items per page (default 20)"}
                    props["page"] = {"type": "integer", "description": "page number (default 1)"}
                    props["search"] = {"type": "string", "description": "optional search keyword"}
                    param_locs.update({"per_page": "query", "page": "query", "search": "query"})

                obs_shape = hint_meta.get("cdp_output_shape")
                verification_status = (
                    "unsupported"
                    if execution_support != "supported"
                    else ("verified_ok" if hint_meta.get("cdp_verified_ok") else "not_tested")
                )
                # If CDP passively verified a concrete 2xx GET response, promote safety to `read_only` (provided no mutation verb!)
                if http_m == "GET" and hint_meta.get("cdp_verified_ok") and safety == "unknown":
                    safety = "read_only"
                    is_ro = True

                # P0-2: ONLY auto-sample confirmed `read_only` GET endpoints without path parameters!
                if (
                    sample_readonly_outputs
                    and verification_status != "verified_ok"
                    and execution_support == "supported"
                    and http_m == "GET"
                    and is_ro
                    and not path_params
                    and "$" not in norm_p
                ):
                    try:
                        rs = client.get(norm_p, params={"per_page": 2} if norm_p.startswith("/api/v4/") else None)
                        rs_ct = (rs.headers.get("content-type") or "").lower()
                        is_spa_html_fallback = ("text/html" in rs_ct or rs.text.lstrip()[:30].lower().startswith("<!doctype html")) and not norm_p.lower().endswith(".html")
                        if sample_succeeded(rs) and not is_spa_html_fallback:
                            verification_status = "verified_ok"
                            if "json" in rs_ct:
                                obs_shape = _infer_json_shape(rs.json())
                        else:
                            # If FastAPI/Pydantic returns 422 with `loc: ["query", "<field>"]`, enrich required query schema!
                            if rs.status_code == 422:
                                try:
                                    err_j = rs.json()
                                    details = err_j.get("detail") if isinstance(err_j, dict) else None
                                    added_req_q = False
                                    if isinstance(details, list):
                                        for item in details:
                                            if isinstance(item, dict) and isinstance(item.get("loc"), list) and len(item["loc"]) >= 2:
                                                if item["loc"][0] == "query":
                                                    qname = str(item["loc"][1])
                                                    if qname not in props:
                                                        props[qname] = {"type": "string", "description": f"required query parameter `{qname}`"}
                                                        param_locs[qname] = "query"
                                                    if item.get("type") == "missing" and qname not in req_fields:
                                                        req_fields.append(qname)
                                                        added_req_q = True
                                    # Re-sample safely if all required query fields are date bounds (`start_date`/`end_date`)
                                    if added_req_q and set(req_fields).issubset({"start_date", "end_date"}):
                                        today_s = time.strftime("%Y-%m-%d")
                                        rs2 = client.get(norm_p, params={"start_date": today_s, "end_date": today_s})
                                        if sample_succeeded(rs2):
                                            verification_status = "verified_ok"
                                            try:
                                                obs_shape = _infer_json_shape(rs2.json())
                                            except Exception:
                                                pass
                                        else:
                                            verification_status = "verified_failed"
                                    else:
                                        verification_status = "verified_failed"
                                except Exception:
                                    verification_status = "verified_failed"
                            else:
                                verification_status = "verified_failed"
                    except Exception:
                        verification_status = "verified_failed"

                has_schema_hint = bool(
                    hint_meta.get("body_fields")
                    or hint_meta.get("query_fields")
                    or hint_meta.get("accepts_json_object")
                )
                tier = (
                    "unsupported"
                    if execution_support != "supported"
                    else (
                        "verified"
                        if verification_status == "verified_ok"
                        else ("schema_defined" if has_schema_hint else "candidate")
                    )
                )

                src_label = str(hint_meta.get("source") or "js_ast")
                tools.append(
                    {
                        "name": tname,
                        "protocol": "rest",
                        "source": src_label,
                        "method": http_m,
                        "path": norm_p,
                        "summary": f"Discovered REST {http_m} {norm_p}",
                        "safety": safety,
                        "read_only": is_ro,
                        "tier": tier,
                        "verification_status": verification_status,
                        "execution_support": execution_support,
                        "unsupported_reason": unsupported_reason,
                        "request_content_type": hint_meta.get("request_content_type") or request_ct,
                        "param_locations": param_locs,
                        "input_schema": {"type": "object", "properties": props, "required": req_fields},
                        "output_schema": None,
                        "observed_output_shape": obs_shape,
                    }
                )

        # 6. Layer 3: Global + dynamic `$.getScript` RPC stub introspection
        rpc_detected = False
        managers: Dict[str, List[str]] = {}
        try:
            r_stub = client.get("/seeyon/ajaxStub.js")
            if r_stub.status_code == 200 and "RJS.extend" in r_stub.text:
                rpc_detected = True
                managers.update(parse_rjs_stubs(r_stub.text))
        except Exception:
            pass
        for dm_url in sorted(dyn_rpc_urls):
            try:
                rdm = client.get(dm_url)
                if rdm.status_code == 200 and "RJS.extend" in rdm.text:
                    rpc_detected = True
                    managers.update(parse_rjs_stubs(rdm.text))
            except Exception:
                continue

        for mgr_name in sorted(managers):
            for m_name in managers[mgr_name]:
                identified_ops_total += 1
                safety = classify_safety("POST", m_name, source="seeyon_rpc")
                if safety != "read_only":
                    skipped_operations.append(
                        {
                            "source": "seeyon_rpc_stub",
                            "method": "POST",
                            "path": f"{mgr_name}.{m_name}",
                            "reason": f"non_readonly_rpc_{safety}",
                        }
                    )
                    continue
                tname = f"rpc_{mgr_name}_{m_name}".lower()
                if tname in used_names:
                    continue
                used_names.add(tname)
                hint = rpc_call_hints.get(f"{mgr_name}.{m_name}".lower())
                arg_desc = f"Positional JSON arguments for `{mgr_name}.{m_name}`"
                if hint:
                    arg_desc += f" (observed JS call arity={hint['observed_arity']}, sample={hint['raw_arg_exprs']})"
                tools.append(
                    {
                        "name": tname,
                        "protocol": "seeyon_rpc",
                        "source": "seeyon_rpc_stub",
                        "method": "POST",
                        "path": f"/seeyon/ajax.do?method=ajaxAction&managerName={mgr_name}",
                        "rpc_manager": mgr_name,
                        "rpc_method": m_name,
                        "call_hint": hint,
                        "summary": f"Seeyon RPC `{mgr_name}.{m_name}`" + (f" [arity={hint['observed_arity']}]" if hint else " (candidate)"),
                        "safety": "read_only",
                        "read_only": True,
                        "tier": "schema_defined" if hint else "candidate",
                        "verification_status": "not_tested",
                        "execution_support": "supported",
                        "unsupported_reason": None,
                        "request_content_type": "application/x-www-form-urlencoded",
                        "param_locations": {"arguments": "rpc_args"},
                        "input_schema": {
                            "type": "object",
                            "properties": {"arguments": {"type": "array", "description": arg_desc}},
                            "required": [],
                        },
                        "output_schema": None,
                        "observed_output_shape": None,
                    }
                )

        # 7. Discover federated SSO sub-systems (e.g., Portal -> 302 ticket -> separate sub-system origin)
        sso_targets: List[Dict[str, str]] = (
            discover_federated_sso_targets(client, base_url, landing_html) if follow_sso else []
        )

    federated_sso_sites: List[Dict[str, Any]] = []
    for target in sso_targets:
        try:
            child_idx_path = discover_site_spec(
                site_name=target["site"],
                base_url=target["base_url"],
                verify_ssl=verify_ssl,
                ca_bundle=ca_bundle,
                sample_readonly_outputs=sample_readonly_outputs,
                follow_sso=False,
                _sso_bootstrap_url=target["initial_sso_url"],
                _sso_auth_meta={
                    "type": "federated_sso_302",
                    "parent_site": site_name,
                    "parent_base_url": base_url,
                    "sso_entry_path": target["sso_entry_path"],
                    "system_title": target["title"],
                },
            )
            c_idx = json.loads(child_idx_path.read_text(encoding="utf-8"))
            federated_sso_sites.append(
                {
                    "site": target["site"],
                    "title": target["title"],
                    "base_url": target["base_url"],
                    "sso_entry_path": target["sso_entry_path"],
                    "spec_index": str(child_idx_path),
                    "total_tools": c_idx["summary"]["total_tools"],
                    "default_authorized_tools": c_idx["summary"]["default_authorized_tools"],
                }
            )
        except Exception as exc:
            federated_sso_sites.append(
                {
                    "site": target["site"],
                    "title": target["title"],
                    "base_url": target["base_url"],
                    "sso_entry_path": target["sso_entry_path"],
                    "error": str(exc),
                }
            )

    # Apply manual overrides from `specs/<site>/_overrides.json` (P2-3)
    tool_overrides = (overrides_data.get("tools") or {}) if isinstance(overrides_data, dict) else {}
    for t in tools:
        ov = tool_overrides.get(t["name"])
        if isinstance(ov, dict):
            for allowed_k in ("summary", "input_schema", "output_schema", "safety", "domain", "tier"):
                if allowed_k in ov:
                    t[allowed_k] = ov[allowed_k]
            t["read_only"] = t.get("safety") == "read_only"
            t["manual_override_applied"] = True

    from .navigation_audit import annotate_navigation
    navigation = annotate_navigation(landing_html, site_name, tools)
    # Partition tools into clean per-domain buckets (consolidating 1-2 tool static JS tail fragments into `misc_rest`)
    raw_domains: Dict[str, List[Dict[str, Any]]] = {}
    for t in tools:
        dom = t.get("domain") or _classify_domain(t)
        raw_domains.setdefault(dom, []).append(t)

    domains_map: Dict[str, List[Dict[str, Any]]] = {}
    consolidate_fragments = len(raw_domains) > 8
    for dom, dtools in raw_domains.items():
        if (
            consolidate_fragments
            and len(dtools) <= 2
            and all(
                str(x.get("source") or "").startswith(("js_", "ast_", "cdp_")) and not x.get("manual_override_applied")
                for x in dtools
            )
        ):
            target_dom = "misc_rest"
        else:
            target_dom = dom
        for x in dtools:
            x["domain"] = target_dom
        domains_map.setdefault(target_dom, []).extend(dtools)

    # Quality & coverage metrics (Section 四 & P1-3 / P1-4 / P2-1)
    verified_ok = sum(1 for t in tools if t["verification_status"] == "verified_ok")
    verified_failed = sum(1 for t in tools if t["verification_status"] == "verified_failed")
    not_tested = sum(1 for t in tools if t["verification_status"] == "not_tested")
    unsupported_cnt = sum(1 for t in tools if t["execution_support"] != "supported")
    tested_total = verified_ok + verified_failed
    default_authorized = sum(1 for t in tools if t["safety"] == "read_only" and t["execution_support"] == "supported")

    coverage_report: Dict[str, Any] = {
        "baseline_operations": baseline_operations,
        "unique_generated_operations": len(tools),
        "count_ratio": round(len(tools) / baseline_operations, 4) if baseline_operations else None,
        "coverage_ratio": "unknown",
    }

    quality_report = {
        "navigation": navigation,
        "identified_operations": identified_ops_total,
        "generated_tools": len(tools),
        "default_authorized_tools": default_authorized,
        "skipped_operations_count": len(skipped_operations),
        "skipped_operations_sample": skipped_operations[:50],
        "openapi_sources": openapi_sources_report,
        "safety_breakdown": {
            "read_only": sum(1 for t in tools if t["safety"] == "read_only"),
            "write": sum(1 for t in tools if t["safety"] == "write"),
            "unknown": sum(1 for t in tools if t["safety"] == "unknown"),
        },
        "tier_breakdown": {
            "verified": sum(1 for t in tools if t["tier"] == "verified"),
            "schema_defined": sum(1 for t in tools if t["tier"] == "schema_defined"),
            "candidate": sum(1 for t in tools if t["tier"] == "candidate"),
            "unsupported": sum(1 for t in tools if t["tier"] == "unsupported"),
        },
        "executability": {
            "verified_ok": verified_ok,
            "verified_failed": verified_failed,
            "not_tested": not_tested,
            "unsupported": unsupported_cnt,
            "tested_count": tested_total,
            "tested_success_rate": round(verified_ok / tested_total, 4) if tested_total > 0 else None,
        },
        "coverage": coverage_report,
    }

    # Atomic write via staging directory so partial failures never corrupt `specs/<site>` and stale domains disappear (P2-3)
    staging_dir = SPECS_DIR / f".staging_{site_name}_{os.getpid()}_{int(time.time() * 1000)}"
    staging_dir.mkdir(parents=True, exist_ok=True)

    try:
        if overrides_data:
            (staging_dir / "_overrides.json").write_text(
                json.dumps(overrides_data, ensure_ascii=False, indent=2), encoding="utf-8"
            )

        domain_index = []
        for dom in sorted(domains_map):
            dom_tools = domains_map[dom]
            dom_file = staging_dir / f"{dom}.json"
            dom_ro = sum(1 for x in dom_tools if x["safety"] == "read_only")
            dom_auth = sum(1 for x in dom_tools if x["safety"] == "read_only" and x["execution_support"] == "supported")
            dom_file.write_text(
                json.dumps(
                    {
                        "site": site_name,
                        "domain": dom,
                        "base_url": base_url,
                        "verify_ssl": bool(verify_ssl),
                        "ca_bundle": ca_bundle or None,
                        "total_tools": len(dom_tools),
                        "readonly_tools": dom_ro,
                        "authorized_default_tools": dom_auth,
                        "tools": dom_tools,
                    },
                    ensure_ascii=False,
                    indent=2,
                ),
                encoding="utf-8",
            )
            domain_index.append(
                {
                    "domain": dom,
                    "file": f"{dom}.json",
                    "total_tools": len(dom_tools),
                    "readonly_tools": dom_ro,
                    "authorized_default_tools": dom_auth,
                }
            )

        index_out = {
            "site": site_name,
            "base_url": base_url,
            "verify_ssl": bool(verify_ssl),
            "ca_bundle": ca_bundle or None,
            "discovered_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            "elapsed_seconds": round(time.time() - t0, 2),
            "auth": auth_config,
            "csrf_captured": bool(csrf_token),
            "summary": {
                "domains_count": len(domain_index),
                "identified_operations": identified_ops_total,
                "total_tools": len(tools),
                "readonly_tools": quality_report["safety_breakdown"]["read_only"],
                "write_tools": quality_report["safety_breakdown"]["write"],
                "unknown_safety_tools": quality_report["safety_breakdown"]["unknown"],
                "default_authorized_tools": default_authorized,
                "verified_ok_tools": verified_ok,
                "multiplexed_plugin_ops": multiplexed_ops_count,
                "federated_sso_sites_count": len(federated_sso_sites),
                "openapi_detected": bool(openapi_docs),
                "graphql_detected": bool(std["graphql"].get("endpoint")),
                "rpc_stub_detected": rpc_detected,
                "ast_scripts_analyzed": len(scanned_js_urls),
                "ast_endpoints_extracted": len(ast_analyzer.endpoints),
                "headless_cdp_active": cdp_report.available,
                "headless_cdp_routes_visited": len(cdp_report.visited_routes),
                "headless_cdp_calls_captured": len(cdp_report.captured_calls),
            },
            "federated_sso_sites": federated_sso_sites,
            "quality_report": quality_report,
            "domains": domain_index,
        }
        (staging_dir / "_index.json").write_text(
            json.dumps(index_out, ensure_ascii=False, indent=2), encoding="utf-8"
        )

        backup_dir = SPECS_DIR / f".backup_{site_name}_{os.getpid()}"
        if backup_dir.exists():
            shutil.rmtree(backup_dir, ignore_errors=True)
        if site_dir.exists():
            site_dir.rename(backup_dir)
        try:
            staging_dir.rename(site_dir)
        except Exception:
            if backup_dir.exists() and not site_dir.exists():
                backup_dir.rename(site_dir)
            raise
        finally:
            if backup_dir.exists():
                shutil.rmtree(backup_dir, ignore_errors=True)
    finally:
        if staging_dir.exists():
            shutil.rmtree(staging_dir, ignore_errors=True)

    return site_dir / "_index.json"
