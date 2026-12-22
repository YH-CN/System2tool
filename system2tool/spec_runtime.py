"""Zero-Code Spec-Driven Runtime: Load `specs/<site>/<domain>.json` -> Validate & Execute via CLI or MCP.

Security & contract guarantees:
- Shared authorization boundary (`build_authorized_toolset`): `tools/list` and `execute_spec_tool`
  share the exact same authorized set (enforcing `domain`, `name_filter`, `tiers`, `allow_writes`,
  `allow_unknown`, and `execution_support == "supported"` BEFORE any network request).
- Pre-flight JSON Schema argument validation (`validate_tool_arguments`): checks `required`, types,
  enums, numeric/string bounds, and path placeholders locally with identical error payloads in CLI & MCP.
- Accurate parameter routing (`path`, `query`, `header`, `cookie`, `body`, `body_raw`) while protecting
  session cookies and authentication headers (`Cookie`, `Authorization`, `X-CSRF-Token`).
- Request body encoding fidelity (`application/json` including top-level arrays, `application/x-www-form-urlencoded`,
  and explicit pre-flight rejection of unsupported media types such as `multipart/form-data`).
- TLS certificate verification enabled by default (`verify_ssl=True`), honoring `ca_bundle` and explicit opt-out.
- Unified MCP stdio engine (`run_mcp_stdio_loop`) with accurate `isError` reporting (including HTTP 4xx/5xx,
  pre-flight blocks, and HTTP 200 responses carrying explicit business errors) plus on-demand search meta-tools
  (`--mode search` / `auto`) for large enterprise domains.
"""
from __future__ import annotations

import json
import os
import re
import ssl
import sys
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

import httpx
from .navigation_audit import menu_matches

from . import __version__
from .generic_discover import SPECS_DIR
from .multipage_sso import (
    load_client_cookies,
    parse_ssr_html_table_response,
    refresh_federated_sso_cookies,
    save_client_cookies,
)
from .response_status import _evaluate_response_status, _looks_like_login_redirect_body
from .session import SESSION_DIR

PROTECTED_HEADER_NAMES = {"cookie", "authorization", "x-csrf-token", "host", "content-length"}


def load_site_index(site_name: str) -> Dict[str, Any]:
    index_path = SPECS_DIR / site_name / "_index.json"
    if not index_path.exists():
        raise FileNotFoundError(
            f"Site index not found: {index_path}. Run `s2t.py discover --site {site_name} --url ...` first."
        )
    return json.loads(index_path.read_text(encoding="utf-8"))


def load_site_spec(site_name: str, domain: str = "") -> Dict[str, Any]:
    site_dir = SPECS_DIR / site_name
    index_path = site_dir / "_index.json"

    if index_path.exists():
        index_data = json.loads(index_path.read_text(encoding="utf-8"))
        indexed_domains = {d["domain"]: d["file"] for d in index_data.get("domains", [])}
        if domain:
            if domain not in indexed_domains:
                raise FileNotFoundError(
                    f"Domain '{domain}' is not active in site '{site_name}'. Available domains: {sorted(indexed_domains)}"
                )
            dom_path = site_dir / indexed_domains[domain]
            if not dom_path.exists():
                raise FileNotFoundError(f"Domain file missing: {dom_path}")
            dom_spec = json.loads(dom_path.read_text(encoding="utf-8"))
            dom_spec.setdefault("verify_ssl", index_data.get("verify_ssl", True))
            dom_spec.setdefault("ca_bundle", index_data.get("ca_bundle"))
            dom_spec.setdefault("auth", index_data.get("auth"))
            return dom_spec

        all_tools: List[Dict[str, Any]] = []
        for dom_name in sorted(indexed_domains):
            dp = site_dir / indexed_domains[dom_name]
            if dp.exists():
                all_tools.extend(json.loads(dp.read_text(encoding="utf-8")).get("tools", []))
        return {
            "site": index_data["site"],
            "base_url": index_data["base_url"],
            "verify_ssl": index_data.get("verify_ssl", True),
            "ca_bundle": index_data.get("ca_bundle"),
            "auth": index_data.get("auth"),
            "domains": index_data.get("domains", []),
            "tools": all_tools,
        }

    raise FileNotFoundError(
        f"Spec not found for site '{site_name}'. Run `s2t.py discover --site {site_name} --url ...` first."
    )


def _load_session_credentials(
    site: str,
    extra_cookies: Optional[Dict[str, str]] = None,
) -> Tuple[httpx.Cookies, Dict[str, str], Dict[str, str]]:
    cookie_jar, protected_names = load_client_cookies(site, SESSION_DIR, extra_cookies=extra_cookies)
    protected_dict = {nm: "1" for nm in protected_names}
    headers: Dict[str, str] = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
    }
    meta_file = SESSION_DIR / f"{site}_meta.json"
    if meta_file.exists():
        try:
            meta = json.loads(meta_file.read_text(encoding="utf-8"))
            if meta.get("csrf_token"):
                headers["X-CSRF-Token"] = str(meta["csrf_token"])
            if meta.get("bearer_token"):
                headers["Authorization"] = f"Bearer {meta['bearer_token']}"
        except Exception:
            pass
    return cookie_jar, protected_dict, headers


def _read_local_env_map() -> Dict[str, str]:
    env_map: Dict[str, str] = {}
    env_file = SPECS_DIR.parent / ".env.local"
    if env_file.exists():
        try:
            for raw in env_file.read_text(encoding="utf-8").splitlines():
                line = raw.strip()
                if line and not line.startswith("#") and "=" in line:
                    k, v = line.split("=", 1)
                    env_map[k.strip()] = v.strip().strip('"').strip("'")
        except Exception:
            pass
    for k, v in os.environ.items():
        if k.endswith(("_USERNAME", "_PASSWORD")):
            env_map[k] = v
    return env_map


def resolve_env_credentials(site: str, auth: Optional[Dict[str, Any]] = None) -> Tuple[str, str]:
    env_map = _read_local_env_map()
    prefixes = [site.upper()]
    if isinstance(auth, dict) and auth.get("parent_site"):
        prefixes.append(str(auth["parent_site"]).upper())
    prefixes.append("S2T")
    for p in prefixes:
        u = env_map.get(f"{p}_USERNAME", "").strip()
        pw = env_map.get(f"{p}_PASSWORD", "").strip()
        if u and pw:
            return u, pw
    return "", ""


def _build_verify_context(verify_ssl: bool, ca_bundle: Optional[str]) -> bool | ssl.SSLContext:
    if ca_bundle:
        p_ca = Path(str(ca_bundle))
        return (
            ssl.create_default_context(capath=str(p_ca))
            if p_ca.is_dir()
            else ssl.create_default_context(cafile=str(p_ca))
        )
    return bool(verify_ssl)


def login_site_session(
    site_name: str = "",
    username: str = "",
    password: str = "",
    save_env: bool = False,
) -> Dict[str, Any]:
    """Authenticate packaged site spec(s) using user credentials without re-running `discover`."""
    from .generic_discover import _auto_login, _extract_csrf_token

    if save_env and username and password:
        env_file = SPECS_DIR.parent / ".env.local"
        existing_lines: List[str] = []
        if env_file.exists():
            existing_lines = [
                ln
                for ln in env_file.read_text(encoding="utf-8").splitlines()
                if not ln.strip().startswith(("S2T_USERNAME=", "S2T_PASSWORD="))
            ]
        existing_lines.append(f"S2T_USERNAME={username}")
        existing_lines.append(f"S2T_PASSWORD={password}")
        env_file.write_text("\n".join(existing_lines).strip() + "\n", encoding="utf-8")

    if not site_name:
        if not SPECS_DIR.exists():
            return {"ok": False, "error": f"No packaged specs directory found at {SPECS_DIR}"}
        candidates = [p.name for p in sorted(SPECS_DIR.iterdir()) if p.is_dir() and (p / "_index.json").exists()]
        if not candidates:
            return {"ok": False, "error": "No packaged site specs found in `specs/`."}
        # Authenticate direct parent sites before federated SSO sub-sites
        ordered = sorted(
            candidates,
            key=lambda s: 1 if (load_site_index(s).get("auth") or {}).get("type") == "federated_sso_302" else 0,
        )
        results = [login_site_session(s, username=username, password=password, save_env=False) for s in ordered]
        return {
            "ok": all(r.get("ok") for r in results),
            "sites_authenticated": results,
        }

    idx = load_site_index(site_name)
    auth = idx.get("auth") or {}
    user, pwd = (username.strip(), password) if (username and password) else resolve_env_credentials(site_name, auth)
    if not user or not pwd:
        return {
            "ok": False,
            "site": site_name,
            "error": "未提供账号密码（请传入 `--user <账号> --password <密码>`，或在 `.env.local` 中填写 `S2T_USERNAME` / `S2T_PASSWORD`）",
        }

    SESSION_DIR.mkdir(parents=True, exist_ok=True)
    desktop_ua = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
    }

    if auth.get("type") == "federated_sso_302":
        parent_site = str(auth.get("parent_site") or "parent")
        parent_url = str(auth.get("parent_base_url") or "").rstrip("/")
        if not parent_url:
            return {"ok": False, "site": site_name, "error": "Federated SSO spec missing `parent_base_url`."}
        parent_verify: bool | ssl.SSLContext = _build_verify_context(
            bool(idx.get("verify_ssl", True)), idx.get("ca_bundle")
        )
        parent_idx_p = SPECS_DIR / parent_site / "_index.json"
        if parent_idx_p.exists():
            p_idx = json.loads(parent_idx_p.read_text(encoding="utf-8"))
            parent_verify = _build_verify_context(bool(p_idx.get("verify_ssl", True)), p_idx.get("ca_bundle"))

        with httpx.Client(base_url=parent_url, verify=parent_verify, follow_redirects=True, timeout=20.0, headers=desktop_ua) as p_client:
            p_auth = _auto_login(p_client, [], user, pwd)
            if len(p_client.cookies.jar) == 0:
                return {"ok": False, "site": site_name, "error": f"SSO 主门户 ({parent_url}) 登录失败，请检查账号密码。"}
            save_client_cookies(parent_site, p_client.cookies, SESSION_DIR)

        ok_sso = refresh_federated_sso_cookies(idx, SPECS_DIR, SESSION_DIR)
        return {
            "ok": ok_sso,
            "site": site_name,
            "base_url": idx["base_url"],
            "auth_mode": f"federated_sso_via_{parent_site} ({p_auth.get('type')})",
            **(
                {}
                if ok_sso
                else {"error": f"SSO 主门户已登录，但换取子系统 `{site_name}` 单点登录票据失败。"}
            ),
        }

    verify_ctx = _build_verify_context(bool(idx.get("verify_ssl", True)), idx.get("ca_bundle"))
    with httpx.Client(base_url=idx["base_url"], verify=verify_ctx, follow_redirects=True, timeout=20.0, headers=desktop_ua) as client:
        l_res = _auto_login(client, [], user, pwd)
        captured_bearer = l_res.pop("_captured_bearer_token", None) if isinstance(l_res, dict) else None
        if len(client.cookies.jar) == 0 and not captured_bearer and l_res.get("type") == "unknown":
            return {"ok": False, "site": site_name, "error": f"站点 `{site_name}` ({idx['base_url']}) 登录失败，请检查账号密码。"}
        save_client_cookies(site_name, client.cookies, SESSION_DIR)
        csrf_token = None
        try:
            rh = client.get("/")
            if rh.status_code == 200:
                csrf_token = _extract_csrf_token(rh.text)
        except Exception:
            pass
        (SESSION_DIR / f"{site_name}_meta.json").write_text(
            json.dumps({"csrf_token": csrf_token, "bearer_token": captured_bearer}, indent=2),
            encoding="utf-8",
        )
    return {
        "ok": True,
        "site": site_name,
        "base_url": idx["base_url"],
        "auth_mode": l_res.get("type", "session"),
        "bearer_captured": bool(captured_bearer),
        "csrf_captured": bool(csrf_token),
    }


def _get_site_client(
    spec: Dict[str, Any],
    extra_cookies: Optional[Dict[str, str]] = None,
) -> httpx.Client:
    cookie_jar, _, base_headers = _load_session_credentials(spec["site"], extra_cookies=extra_cookies)

    ca_bundle = spec.get("ca_bundle")
    if ca_bundle:
        p_ca = Path(str(ca_bundle))
        verify_setting: bool | ssl.SSLContext = (
            ssl.create_default_context(capath=str(p_ca))
            if p_ca.is_dir()
            else ssl.create_default_context(cafile=str(p_ca))
        )
    else:
        verify_setting = bool(spec.get("verify_ssl", True))

    return httpx.Client(
        base_url=spec["base_url"],
        cookies=cookie_jar,
        verify=verify_setting,
        follow_redirects=True,
        timeout=20.0,
        headers=base_headers,
    )


def _tool_safety(tool: Dict[str, Any]) -> str:
    if "safety" in tool and tool["safety"] in ("read_only", "write", "unknown"):
        return str(tool["safety"])
    return "read_only" if tool.get("read_only") is True else "write"


def _matches_filter(tool: Dict[str, Any], name_filter: str) -> bool:
    if not name_filter:
        return True
    kw = name_filter.lower()
    return kw in tool["name"].lower() or kw in (tool.get("summary") or "").lower()


def build_authorized_toolset(
    site_name: str,
    *,
    domain: str = "",
    allow_writes: bool = False,
    allow_unknown: bool = False,
    name_filter: str = "",
    tiers: Optional[Iterable[str]] = None,
) -> Tuple[Dict[str, Any], Dict[str, Dict[str, Any]], Dict[str, Dict[str, Any]]]:
    """Return `(spec, authorized_tools_by_name, all_scope_tools_by_name)` sharing one strict boundary."""
    spec = load_site_spec(site_name, domain=domain)
    tier_set = set(tiers) if tiers else None
    all_map: Dict[str, Dict[str, Any]] = {t["name"]: t for t in spec.get("tools", [])}
    auth_map: Dict[str, Dict[str, Any]] = {}

    for t in spec.get("tools", []):
        if not _matches_filter(t, name_filter):
            continue
        if tier_set is not None and t.get("tier", "candidate") not in tier_set:
            continue
        if tier_set == {"verified"} and t.get("verification_status") != "verified_ok":
            continue
        if t.get("execution_support", "supported") != "supported":
            continue
        safety = _tool_safety(t)
        if safety == "read_only":
            auth_map[t["name"]] = t
        elif safety == "write" and allow_writes:
            auth_map[t["name"]] = t
        elif safety == "unknown" and allow_unknown:
            auth_map[t["name"]] = t

    return spec, auth_map, all_map


def _check_json_type(field_path: str, val: Any, schema: Dict[str, Any], errors: List[str]) -> None:
    if not isinstance(schema, dict):
        return
    if "anyOf" in schema and isinstance(schema["anyOf"], list):
        sub_errs: List[List[str]] = []
        for sub in schema["anyOf"]:
            tmp: List[str] = []
            _check_json_type(field_path, val, sub, tmp)
            if not tmp:
                return
            sub_errs.append(tmp)
        errors.append(f"Field '{field_path}' did not match any allowed schema in anyOf")
        return

    expected = schema.get("type")
    if expected == "string":
        if not isinstance(val, str):
            errors.append(f"Field '{field_path}' must be string, got {type(val).__name__}")
            return
        if "minLength" in schema and len(val) < int(schema["minLength"]):
            errors.append(f"Field '{field_path}' length < minLength ({schema['minLength']})")
        if "maxLength" in schema and len(val) > int(schema["maxLength"]):
            errors.append(f"Field '{field_path}' length > maxLength ({schema['maxLength']})")
    elif expected == "integer":
        if isinstance(val, bool) or not isinstance(val, int):
            errors.append(f"Field '{field_path}' must be integer, got {type(val).__name__}")
            return
        if "minimum" in schema and val < schema["minimum"]:
            errors.append(f"Field '{field_path}' < minimum ({schema['minimum']})")
        if "maximum" in schema and val > schema["maximum"]:
            errors.append(f"Field '{field_path}' > maximum ({schema['maximum']})")
    elif expected == "number":
        if isinstance(val, bool) or not isinstance(val, (int, float)):
            errors.append(f"Field '{field_path}' must be number, got {type(val).__name__}")
            return
        if "minimum" in schema and val < schema["minimum"]:
            errors.append(f"Field '{field_path}' < minimum ({schema['minimum']})")
        if "maximum" in schema and val > schema["maximum"]:
            errors.append(f"Field '{field_path}' > maximum ({schema['maximum']})")
    elif expected == "boolean":
        if not isinstance(val, bool):
            errors.append(f"Field '{field_path}' must be boolean, got {type(val).__name__}")
            return
    elif expected == "array":
        if not isinstance(val, list):
            errors.append(f"Field '{field_path}' must be array, got {type(val).__name__}")
            return
        item_schema = schema.get("items")
        if isinstance(item_schema, dict):
            for idx, item in enumerate(val[:50]):
                _check_json_type(f"{field_path}[{idx}]", item, item_schema, errors)
    elif expected == "object":
        if not isinstance(val, dict):
            errors.append(f"Field '{field_path}' must be object, got {type(val).__name__}")
            return
        sub_props = schema.get("properties") or {}
        for req_k in schema.get("required") or []:
            if req_k not in val or val[req_k] is None:
                errors.append(f"Missing required field '{field_path}.{req_k}'")
        for sk, sv in val.items():
            if sv is not None and sk in sub_props:
                _check_json_type(f"{field_path}.{sk}", sv, sub_props[sk], errors)

    if "enum" in schema and isinstance(schema["enum"], list) and val not in schema["enum"]:
        errors.append(f"Field '{field_path}' value {val!r} not in enum {schema['enum']}")


def validate_tool_arguments(
    tool: Dict[str, Any],
    args: Dict[str, Any],
    session_cookies: Optional[Dict[str, str]] = None,
) -> List[str]:
    """Validate required fields, JSON Schema types/constraints, and protected auth headers/cookies."""
    errors: List[str] = []
    if not isinstance(args, dict):
        return [f"Arguments must be a JSON object, got {type(args).__name__}"]

    input_schema = tool.get("input_schema") or {}
    props = input_schema.get("properties") or {}
    required = input_schema.get("required") or []
    locs = tool.get("param_locations") or {}
    protected_cookies = set((session_cookies or {}).keys())

    for req_field in required:
        if req_field not in args or args[req_field] is None:
            errors.append(f"Missing required parameter '{req_field}'")
        elif locs.get(req_field) == "path" and str(args[req_field]).strip() == "":
            errors.append(f"Path parameter '{req_field}' cannot be empty")

    for k, v in args.items():
        if v is None:
            continue
        loc = locs.get(k)
        if loc == "header" and k.lower() in PROTECTED_HEADER_NAMES:
            errors.append(f"Header parameter '{k}' cannot override protected authentication/session header")
            continue
        if loc == "cookie" and k in protected_cookies:
            errors.append(f"Cookie parameter '{k}' cannot override active session cookie")
            continue
        if k in props:
            _check_json_type(k, v, props[k], errors)

    return errors


def execute_spec_tool(
    site_name: str,
    tool_name: str,
    arguments: Dict[str, Any],
    allow_writes: bool = False,
    allow_unknown: bool = False,
    domain: str = "",
    name_filter: str = "",
    tiers: Optional[Iterable[str]] = None,
) -> Dict[str, Any]:
    spec, auth_map, all_map = build_authorized_toolset(
        site_name,
        domain=domain,
        allow_writes=allow_writes,
        allow_unknown=allow_unknown,
        name_filter=name_filter,
        tiers=tiers,
    )

    # 1. Pre-flight authorization & capability check (P0-1, P0-2, P1-6) -> ZERO network requests on failure
    if tool_name not in auth_map:
        raw_tool = all_map.get(tool_name)
        if raw_tool is None:
            # Check if tool exists in another domain of the same site to give a clear unauthorized message
            try:
                full_site = load_site_spec(site_name)
                other = next((x for x in full_site["tools"] if x["name"] == tool_name), None)
            except Exception:
                other = None
            if other is not None:
                return {
                    "ok": False,
                    "status": "unauthorized_tool",
                    "tool": tool_name,
                    "error": f"Tool '{tool_name}' belongs to domain '{other.get('domain')}', outside authorized domain '{domain}'.",
                }
            return {
                "ok": False,
                "status": "not_found",
                "tool": tool_name,
                "error": f"Tool '{tool_name}' not found in site '{site_name}'.",
            }

        if not _matches_filter(raw_tool, name_filter) or (tiers and raw_tool.get("tier", "candidate") not in set(tiers)):
            return {
                "ok": False,
                "status": "unauthorized_tool",
                "tool": tool_name,
                "error": f"Tool '{tool_name}' is excluded by the active authorization filter.",
            }
        if raw_tool.get("execution_support", "supported") != "supported":
            return {
                "ok": False,
                "status": "unsupported_operation",
                "tool": tool_name,
                "error": raw_tool.get("unsupported_reason")
                or f"Tool '{tool_name}' uses an unsupported encoding ({raw_tool.get('request_content_type')}).",
            }
        safety = _tool_safety(raw_tool)
        if safety == "unknown" and not allow_unknown:
            return {
                "ok": False,
                "status": "blocked_unknown_safety",
                "tool": tool_name,
                "error": f"Tool '{tool_name}' ({raw_tool['method']} {raw_tool['path']}) has unconfirmed side-effects (safety=unknown) and is blocked by default.",
            }
        return {
            "ok": False,
            "status": "blocked_write_operation",
            "tool": tool_name,
            "error": f"Tool '{tool_name}' ({raw_tool['method']} {raw_tool['path']}) is a write operation and blocked by default.",
        }

    tool = auth_map[tool_name]
    args = dict(arguments) if isinstance(arguments, dict) else arguments
    _, session_cookies, _ = _load_session_credentials(spec["site"])

    # 2. Pre-flight schema & security validation (P1-2, P1-5) -> ZERO network requests on failure
    val_errors = validate_tool_arguments(tool, args if args is not None else {}, session_cookies=session_cookies)
    if val_errors:
        return {
            "ok": False,
            "status": "validation_error",
            "tool": tool_name,
            "error": "; ".join(val_errors),
            "errors": val_errors,
        }

    args = dict(args or {})
    protocol = tool.get("protocol", "rest")

    # Auto-authenticate lazily from `.env.local` if packaged tool has no local session cookies or bearer token yet
    has_bearer_meta = False
    meta_p = SESSION_DIR / f"{spec['site']}_meta.json"
    if meta_p.exists():
        try:
            has_bearer_meta = bool(json.loads(meta_p.read_text(encoding="utf-8")).get("bearer_token"))
        except Exception:
            has_bearer_meta = False
    has_cookie_file = (
        has_bearer_meta
        or (SESSION_DIR / f"{spec['site']}_cookies_jar.json").exists()
        or (SESSION_DIR / f"{spec['site']}_cookies.json").exists()
    )
    if not has_cookie_file and resolve_env_credentials(spec["site"], spec.get("auth")) != ("", ""):
        login_site_session(spec["site"])

    # 3. Multiplexed JSON Plugin Gateway
    if protocol == "multiplexed_json":
        disp = tool["dispatch"]
        p = dict(args.get("params") or {})
        if disp.get("sub_method"):
            p["methodnm"] = disp["sub_method"]
        body = {"managerName": disp["manager"], "methodName": disp["method"], "params": p}
        def _post_gw() -> httpx.Response:
            with _get_site_client(spec) as client:
                return client.post(tool["path"], json=body, headers={"X-Requested-With": "XMLHttpRequest"})

        resp = _post_gw()
        if (resp.status_code in (401, 403) or "__LOGOUT" in resp.text[:60]) and resolve_env_credentials(spec["site"], spec.get("auth")) != ("", ""):
            if login_site_session(spec["site"]).get("ok"):
                resp = _post_gw()
        try:
            data = resp.json()
        except Exception:
            data = resp.text[:4000]
        status, err_msg = _evaluate_response_status(resp.status_code, data, protocol)
        sub_label = f"({disp['sub_method']})" if disp.get("sub_method") else ""
        out: Dict[str, Any] = {
            "ok": status == "ok",
            "status": status,
            "http_status": resp.status_code,
            "tool": tool_name,
            "endpoint": f"GATEWAY {tool['path']} -> {disp['manager']}.{disp['method']}{sub_label}",
            "data": data,
        }
        if err_msg:
            out["error"] = err_msg
        return out

    # 4. Seeyon RPC protocol
    if protocol == "seeyon_rpc":
        rpc_args = args.get("arguments") or []
        def _post_rpc() -> httpx.Response:
            with _get_site_client(spec) as client:
                return client.post(
                    tool["path"],
                    data={"managerMethod": tool["rpc_method"], "arguments": json.dumps(rpc_args, ensure_ascii=False)},
                    headers={"X-Requested-With": "XMLHttpRequest"},
                )

        resp = _post_rpc()
        if (resp.status_code in (401, 403) or "__LOGOUT" in resp.text[:60] or "login_form" in resp.text[:600]) and resolve_env_credentials(spec["site"], spec.get("auth")) != ("", ""):
            if login_site_session(spec["site"]).get("ok"):
                resp = _post_rpc()
        try:
            data = resp.json()
        except Exception:
            data = resp.text[:4000]
        status, err_msg = _evaluate_response_status(resp.status_code, data, protocol)
        out = {
            "ok": status == "ok",
            "status": status,
            "http_status": resp.status_code,
            "tool": tool_name,
            "endpoint": f"RPC {tool['rpc_manager']}.{tool['rpc_method']}",
            "data": data,
        }
        if err_msg:
            out["error"] = err_msg
        return out

    # 5. GraphQL Query protocol
    if protocol == "graphql":
        field = tool["graphql_field"]
        selection = args.pop("_selection", "__typename")
        gql_args = ", ".join(f"{k}: {json.dumps(v)}" for k, v in args.items() if v is not None)
        call_expr = f"{field}({gql_args})" if gql_args else field
        query_str = f"{{ {call_expr} {{ {selection} }} }}"
        with _get_site_client(spec) as client:
            resp = client.post(tool["path"], json={"query": query_str})
            try:
                data = resp.json()
            except Exception:
                data = resp.text[:4000]
        status, err_msg = _evaluate_response_status(resp.status_code, data, protocol)
        out = {
            "ok": status == "ok",
            "status": status,
            "http_status": resp.status_code,
            "tool": tool_name,
            "endpoint": f"GraphQL {field}",
            "data": data,
        }
        if err_msg:
            out["error"] = err_msg
        return out

    # 6. Standard REST protocol (with path, query, header, cookie, and content-type-aware body encoding)
    path = tool["path"]
    query_params: Dict[str, Any] = {}
    extra_headers: Dict[str, str] = {}
    extra_cookies: Dict[str, str] = {}
    body_params: Dict[str, Any] = {}
    has_raw_body = False
    raw_body_value: Any = None
    locs = tool.get("param_locations") or {}

    for k, v in args.items():
        if v is None:
            continue
        loc = locs.get(k, "query" if tool["method"] == "GET" else "body")
        if loc == "path":
            path = path.replace("{" + k + "}", urllib.parse.quote(str(v), safe="") if "/" in str(v) else str(v))
        elif loc == "query":
            query_params[k] = v
        elif loc == "header":
            extra_headers[k] = str(v)
        elif loc == "cookie":
            extra_cookies[k] = str(v)
        elif loc == "body_raw":
            has_raw_body = True
            raw_body_value = v
        else:
            body_params[k] = v

    unreplaced = re.findall(r"\{([A-Za-z0-9_]+)\}", path)
    if unreplaced:
        return {
            "ok": False,
            "status": "validation_error",
            "tool": tool_name,
            "error": f"Unresolved path placeholder(s): {unreplaced}",
            "errors": [f"Missing required path parameter '{u}'" for u in unreplaced],
        }

    content_type = tool.get("request_content_type")
    payload = raw_body_value if has_raw_body else body_params
    has_body = has_raw_body or bool(body_params)

    req_kwargs: Dict[str, Any] = {"params": query_params}
    if extra_headers:
        req_kwargs["headers"] = extra_headers
    if has_body and tool["method"] != "GET":
        if content_type == "application/x-www-form-urlencoded" or protocol == "ssr_html_table":
            if not isinstance(payload, dict):
                return {
                    "ok": False,
                    "status": "validation_error",
                    "tool": tool_name,
                    "error": "Form-urlencoded request body requires an object mapping.",
                }
            req_kwargs["data"] = payload
        else:
            req_kwargs["json"] = payload

    def _send_once() -> httpx.Response:
        with _get_site_client(spec, extra_cookies=extra_cookies) as client:
            return client.request(tool["method"], path, **req_kwargs)

    resp = _send_once()

    # Automatic passwordless SSO ticket renewal (or full credential re-login) if session expired
    is_sso = (spec.get("auth") or {}).get("type") == "federated_sso_302"
    final_url_low = str(resp.url).lower()
    session_expired = (
        resp.status_code in (401, 403)
        or ("login" in final_url_low and "login" not in path.lower())
        or _looks_like_login_redirect_body(resp.text)
    )
    if session_expired:
        recovered = False
        if is_sso:
            recovered = refresh_federated_sso_cookies(spec, SPECS_DIR, SESSION_DIR)
        if not recovered and resolve_env_credentials(spec["site"], spec.get("auth")) != ("", ""):
            recovered = bool(login_site_session(spec["site"]).get("ok"))
        if recovered:
            resp = _send_once()

    if protocol == "ssr_html_table" and not _looks_like_login_redirect_body(resp.text):
        data: Any = parse_ssr_html_table_response(resp.text) if 200 <= resp.status_code < 300 else resp.text[:4000]
    else:
        try:
            data = resp.json()
        except Exception:
            data = resp.text[:4000]

    status, err_msg = _evaluate_response_status(resp.status_code, data, protocol)
    out = {
        "ok": status == "ok",
        "status": status,
        "http_status": resp.status_code,
        "tool": tool_name,
        "endpoint": f"{tool['method']} {path}",
        "data": data,
    }
    if err_msg:
        out["error"] = err_msg
    return out


import urllib.parse  # noqa: E402


def format_mcp_tool_entry(t: Dict[str, Any]) -> Dict[str, Any]:
    desc = f"[{t['method']} {t['path']} | tier={t.get('tier', 'candidate')}] {t['summary']}"
    if t.get("menu_paths"):
        desc += " | 菜单 " + " / ".join(" → ".join(p) for p in t["menu_paths"])[:240]
    if t.get("observed_output_shape") is not None:
        desc += f" | Output shape: {json.dumps(t['observed_output_shape'], ensure_ascii=False)[:220]}"
    elif t.get("output_schema") is not None:
        desc += f" | Output schema: {json.dumps(t['output_schema'], ensure_ascii=False)[:220]}"
    return {
        "name": t["name"],
        "description": desc,
        "inputSchema": t["input_schema"],
        "annotations": {"readOnlyHint": _tool_safety(t) == "read_only", "openWorldHint": False},
    }


def handle_mcp_jsonrpc_message(
    msg: Dict[str, Any],
    *,
    server_name: str,
    list_tools_fn: Callable[[], List[Dict[str, Any]]],
    call_tool_fn: Callable[[str, Dict[str, Any]], Dict[str, Any]],
) -> Optional[Dict[str, Any]]:
    """Shared MCP JSON-RPC 2.0 request processor used by BOTH Python capabilities and Spec runtime (P2-4)."""
    msg_id = msg.get("id")
    if msg_id is None:
        return None
    method = msg.get("method")
    params = msg.get("params") or {}

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": server_name, "version": __version__},
            },
        }
    if method == "ping":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {"tools": list_tools_fn()}}
    if method == "tools/call":
        tname = params.get("name", "")
        targs = params.get("arguments") or {}
        try:
            res = call_tool_fn(tname, targs)
            is_err = not bool(res.get("ok", True)) if isinstance(res, dict) else False
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(res, ensure_ascii=False, indent=2)}],
                    "structuredContent": res,
                    "isError": is_err,
                },
            }
        except Exception as exc:
            err_payload = {"ok": False, "status": "exception", "tool": tname, "error": str(exc)}
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(err_payload, ensure_ascii=False, indent=2)}],
                    "structuredContent": err_payload,
                    "isError": True,
                },
            }

    return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}


def run_mcp_stdio_loop(
    *,
    server_name: str,
    list_tools_fn: Callable[[], List[Dict[str, Any]]],
    call_tool_fn: Callable[[str, Dict[str, Any]], Dict[str, Any]],
) -> None:
    if hasattr(sys.stdin, "reconfigure"):
        sys.stdin.reconfigure(encoding="utf-8")
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        resp = handle_mcp_jsonrpc_message(
            msg,
            server_name=server_name,
            list_tools_fn=list_tools_fn,
            call_tool_fn=call_tool_fn,
        )
        if resp is not None:
            sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            sys.stdout.flush()


def build_site_mcp_handlers(
    site_name: str,
    *,
    include_writes: bool = False,
    include_unknown: bool = False,
    domain: str = "",
    name_filter: str = "",
    tiers: Optional[Iterable[str]] = None,
    mode: str = "direct",
    auto_search_threshold: int = 80,
) -> Tuple[str, Callable[[], List[Dict[str, Any]]], Callable[[str, Dict[str, Any]], Dict[str, Any]]]:
    """Build `(server_name, list_tools_fn, call_tool_fn)` for a site/domain in `direct` or `search` mode (P2-2)."""
    _, auth_map, _ = build_authorized_toolset(
        site_name,
        domain=domain,
        allow_writes=include_writes,
        allow_unknown=include_unknown,
        name_filter=name_filter,
        tiers=tiers,
    )
    server_name = f"system2tool-{site_name}-{domain}" if domain else f"system2tool-{site_name}"

    use_search_mode = mode == "search" or (mode == "auto" and len(auth_map) > auto_search_threshold)

    if not use_search_mode:
        manifest = [format_mcp_tool_entry(t) for t in auth_map.values()]

        def _list_direct() -> List[Dict[str, Any]]:
            return manifest

        def _call_direct(tname: str, targs: Dict[str, Any]) -> Dict[str, Any]:
            return execute_spec_tool(
                site_name,
                tname,
                targs,
                allow_writes=include_writes,
                allow_unknown=include_unknown,
                domain=domain,
                name_filter=name_filter,
                tiers=tiers,
            )

        return server_name, _list_direct, _call_direct

    # On-demand retrieval mode for massive enterprise domains (e.g., 700-3000 RPC tools) -> 3 compact meta-tools
    meta_manifest: List[Dict[str, Any]] = [
        {
            "name": "search_tools",
            "description": f"Search across {len(auth_map)} authorized tools in `{server_name}` by keyword(s).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "query": {"type": "string", "description": "Space-separated keywords (e.g. 'pending list', 'budget case')"},
                    "limit": {"type": "integer", "description": "Max results to return (default 15)", "minimum": 1, "maximum": 50},
                },
                "required": ["query"],
            },
            "annotations": {"readOnlyHint": True, "openWorldHint": False},
        },
        {
            "name": "describe_tool",
            "description": "Inspect the full inputSchema, parameter locations, and output shape of an authorized tool.",
            "inputSchema": {
                "type": "object",
                "properties": {"tool_name": {"type": "string", "description": "Exact tool name returned by `search_tools`"}},
                "required": ["tool_name"],
            },
            "annotations": {"readOnlyHint": True, "openWorldHint": False},
        },
        {
            "name": "call_tool",
            "description": "Invoke an authorized tool by name with validated JSON arguments.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "tool_name": {"type": "string", "description": "Exact tool name to invoke"},
                    "arguments": {"type": "object", "description": "Tool arguments matching its `inputSchema`"},
                },
                "required": ["tool_name"],
            },
            "annotations": {"readOnlyHint": not include_writes, "openWorldHint": False},
        },
    ]

    def _list_meta() -> List[Dict[str, Any]]:
        return meta_manifest

    def _call_meta(meta_name: str, meta_args: Dict[str, Any]) -> Dict[str, Any]:
        if not isinstance(meta_args, dict):
            return {"ok": False, "status": "validation_error", "error": "Arguments must be an object"}
        if meta_name == "search_tools":
            q = str(meta_args.get("query") or "").strip().lower()
            if not q:
                return {"ok": False, "status": "validation_error", "error": "Missing required parameter 'query'"}
            limit = int(meta_args.get("limit") or 15)
            tokens = [tok for tok in q.split() if tok]
            scored = []
            for t in auth_map.values():
                hay = f"{t['name']} {t.get('domain', '')} {t.get('path', '')} {t.get('summary', '')}".lower()
                hits = sum(2 if tok in t["name"].lower() else (1 if tok in hay else 0) for tok in tokens)
                if menu_matches(t, q):
                    hits += 5
                if hits > 0:
                    if t.get("tier") == "verified":
                        hits += 1
                    scored.append((hits, t))
            scored.sort(key=lambda x: (-x[0], x[1]["name"]))
            matches = [
                {
                    "name": t["name"],
                    "domain": t.get("domain"),
                    "tier": t.get("tier"),
                    "endpoint": f"{t['method']} {t['path']}",
                    "summary": t["summary"],
                    "required_params": t["input_schema"].get("required") or [],
                    "menu_paths": t.get("menu_paths", []),
                }
                for _, t in scored[: max(1, min(limit, 50))]
            ]
            return {"ok": True, "status": "ok", "total_authorized": len(auth_map), "count": len(matches), "matches": matches}

        if meta_name == "describe_tool":
            target = str(meta_args.get("tool_name") or "")
            if not target:
                return {"ok": False, "status": "validation_error", "error": "Missing required parameter 'tool_name'"}
            if target not in auth_map:
                return {"ok": False, "status": "unauthorized_tool", "tool": target, "error": f"Tool '{target}' is not in authorized set"}
            t = auth_map[target]
            return {
                "ok": True,
                "status": "ok",
                "tool": {
                    "name": t["name"],
                    "domain": t.get("domain"),
                    "protocol": t.get("protocol"),
                    "endpoint": f"{t['method']} {t['path']}",
                    "safety": _tool_safety(t),
                    "tier": t.get("tier"),
                    "summary": t["summary"],
                    "menu_paths": t.get("menu_paths", []),
                    "param_locations": t.get("param_locations"),
                    "input_schema": t["input_schema"],
                    "output_schema": t.get("output_schema"),
                    "observed_output_shape": t.get("observed_output_shape"),
                },
            }

        if meta_name == "call_tool":
            target = str(meta_args.get("tool_name") or "")
            if not target:
                return {"ok": False, "status": "validation_error", "error": "Missing required parameter 'tool_name'"}
            sub_args = meta_args.get("arguments") or {}
            return execute_spec_tool(
                site_name,
                target,
                sub_args,
                allow_writes=include_writes,
                allow_unknown=include_unknown,
                domain=domain,
                name_filter=name_filter,
                tiers=tiers,
            )

        return {"ok": False, "status": "not_found", "error": f"Unknown meta-tool '{meta_name}'"}

    return server_name, _list_meta, _call_meta


def serve_site_mcp_stdio(
    site_name: str,
    include_writes: bool = False,
    include_unknown: bool = False,
    domain: str = "",
    name_filter: str = "",
    tiers: Optional[Iterable[str]] = None,
    mode: str = "direct",
) -> None:
    """Serve `specs/<site>/<domain>.json` (or all domains of `<site>`) as a standard MCP stdio server."""
    server_name, list_fn, call_fn = build_site_mcp_handlers(
        site_name,
        include_writes=include_writes,
        include_unknown=include_unknown,
        domain=domain,
        name_filter=name_filter,
        tiers=tiers,
        mode=mode,
    )
    run_mcp_stdio_loop(server_name=server_name, list_tools_fn=list_fn, call_tool_fn=call_fn)
