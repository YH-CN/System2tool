"""Layer-3 Headless Chromium CDP Passive Network Recorder, Native Auth Executor, & Safe Route Walker.

Strictly non-GUI (no visual screen / no mouse coordinate control; pure background V8 + CDP network plane):
1. Native Frontend Auth Execution:
   - Loads the site in headless Chromium so ANY custom JS login encryption (RSA/DES/AES/SM2/MD5/OAuth2/OIDC/CAS redirect/CSRF)
     runs natively in V8.
   - Automatically captures session Cookies, `localStorage` / `sessionStorage` JWT Bearer tokens, and live auth headers
     (`Authorization`, `X-CSRF-Token`, `X-XSRF-TOKEN`, custom `X-Token` / `Token`) observed on real XHR/Fetch traffic.
2. Zero-Mutation Request Firewall (`page.route`):
   - All `fetch` / `xhr` API traffic is recorded BEFORE reaching the wire.
   - Once login completes (`firewall_armed = True`), any non-read-only mutation request (`DELETE`, `PUT`, `PATCH`, or `POST`
     outside safe read-only RPC/GraphQL queries) is **intercepted, recorded with its full real serialized payload & headers,
     and immediately aborted locally (`route.abort("blockedbyclient")`)** so ZERO destructive side effects ever hit the server!
3. Memory Router & Safe Route Traversal:
   - Reads in-memory SPA routes (`window.__NEXT_DATA__`, Vue Router `$router.getRoutes()`, React Router DOM `<a href>`,
     plus L2 AST-discovered `spa_routes`) and navigates through them safely to capture lazy-loaded JS chunks,
     dynamic runtime endpoints, and real JSON response schemas.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

NON_API_RESOURCE_TYPES = {"image", "stylesheet", "font", "media"}
STATIC_EXTS = (
    ".js", ".mjs", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp",
    ".woff", ".woff2", ".ttf", ".eot", ".map", ".mp4", ".mp3",
)
DANGEROUS_ROUTE_KEYWORDS = (
    "logout", "signout", "sign_out", "logoff", "delete", "remove", "destroy", "drop", "reset", "repeal",
)
AUTH_HEADER_CANDIDATES = (
    "authorization", "x-csrf-token", "x-xsrf-token", "x-token", "token", "access-token", "x-access-token",
)
TOKEN_STORAGE_KEYS = (
    "access_token", "token", "jwt", "auth_token", "id_token", "bearer_token", "userToken", "Admin-Token",
)


def find_local_chromium_executable() -> Optional[str]:
    """Locate an installed Chrome/Edge/Chromium binary on Windows/Linux/macOS without requiring internet download."""
    env_exe = os.environ.get("S2T_BROWSER_EXECUTABLE", "").strip()
    if env_exe and Path(env_exe).exists():
        return env_exe

    for cmd in ("chrome", "google-chrome", "chromium", "chromium-browser", "msedge"):
        found = shutil.which(cmd)
        if found:
            return found

    candidates = [
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        "/usr/bin/google-chrome",
        "/usr/bin/chromium",
        "/usr/bin/chromium-browser",
    ]
    for c in candidates:
        if Path(c).exists():
            return c
    return None


def _generalize_runtime_path(raw_path: str) -> Tuple[str, List[str]]:
    """Normalize concrete runtime IDs (`/api/users/42/items/550e8400-e29b-...`) into parameterized OpenAPI paths."""
    clean = raw_path.split("?", 1)[0].split("#", 1)[0]
    if not clean.startswith("/"):
        clean = "/" + clean
    parts = clean.split("/")
    out_parts: List[str] = []
    params: List[str] = []
    idx = 0
    for seg in parts:
        if not seg:
            out_parts.append("")
            continue
        is_int = bool(re.fullmatch(r"-?\d{1,19}", seg))
        is_uuid = bool(re.fullmatch(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", seg))
        is_hex_oid = bool(re.fullmatch(r"[0-9a-fA-F]{24,64}", seg))
        if is_int or is_uuid or is_hex_oid:
            idx += 1
            pname = "id" if idx == 1 else f"id_{idx}"
            out_parts.append("{" + pname + "}")
            params.append(pname)
        else:
            out_parts.append(seg)
    joined = "/".join(out_parts) or "/"
    return re.sub(r"/{2,}", "/", joined), params


@dataclass
class CdpCapturedCall:
    method: str
    norm_path: str
    concrete_path: str
    path_params: List[str] = field(default_factory=list)
    query_params: Dict[str, str] = field(default_factory=dict)
    request_content_type: Optional[str] = None
    request_body_sample: Any = None
    response_status: Optional[int] = None
    response_json_sample: Any = None
    aborted_by_firewall: bool = False


@dataclass
class CdpCaptureReport:
    available: bool = False
    error: Optional[str] = None
    login_performed: bool = False
    visited_routes: List[str] = field(default_factory=list)
    loaded_script_urls: Set[str] = field(default_factory=set)
    captured_calls: Dict[Tuple[str, str], CdpCapturedCall] = field(default_factory=dict)
    captured_cookies: List[Dict[str, str]] = field(default_factory=list)
    captured_auth_headers: Dict[str, str] = field(default_factory=dict)
    captured_bearer_token: Optional[str] = None
    final_html: str = ""
    final_url: str = ""
    external_origins_seen: Set[str] = field(default_factory=set)


def _is_safe_readonly_post(path: str, post_data: Optional[str]) -> bool:
    """Allow GraphQL queries (non-mutation) and read-only RPC/table queries through the CDP firewall."""
    low = path.lower()
    body = (post_data or "").strip()
    if "graphql" in low:
        return "mutation" not in body[:200].lower()
    if "ajax.do" in low and "managermethod=" in body.lower():
        m = re.search(r"managerMethod=([A-Za-z0-9_]+)", body)
        if m and m.group(1).lower().startswith(("get", "find", "query", "list", "load", "count", "check", "is", "has", "select")):
            return True
    if low.endswith(("/list", "/myprojectpmlist", "/mysubmitlist", "/receivelist", "/getmailreceivecount")):
        return True
    return False


def run_headless_cdp_capture(
    *,
    base_url: str,
    username: str = "",
    password: str = "",
    verify_ssl: bool = True,
    seed_cookies: Optional[List[Dict[str, str]]] = None,
    seed_bearer_token: Optional[str] = None,
    candidate_spa_routes: Optional[Iterable[str]] = None,
    max_routes: int = 12,
    timeout_ms: int = 12000,
) -> CdpCaptureReport:
    """Run headless Chromium + CDP passive network capture with strict write-abort firewall."""
    report = CdpCaptureReport()
    try:
        from playwright.sync_api import sync_playwright
    except Exception as exc:
        report.error = f"playwright_unavailable: {exc}"
        return report

    exe_path = find_local_chromium_executable()
    base_url = base_url.rstrip("/")
    parsed_base = urllib.parse.urlparse(base_url)
    base_origin = f"{parsed_base.scheme}://{parsed_base.netloc}"

    firewall_armed = False

    try:
        with sync_playwright() as pw:
            launch_kwargs: Dict[str, Any] = {
                "headless": True,
                "args": ["--disable-gpu", "--no-sandbox", "--disable-dev-shm-usage"],
            }
            if exe_path:
                launch_kwargs["executable_path"] = exe_path

            browser = pw.chromium.launch(**launch_kwargs)
            ctx_kwargs: Dict[str, Any] = {
                "ignore_https_errors": not verify_ssl,
                "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
            }
            context = browser.new_context(**ctx_kwargs)

            # Seed existing HTTP protocol login cookies / JWT into browser context so we don't even have to re-login if L1 succeeded
            if seed_cookies:
                pw_cookies = []
                for c in seed_cookies:
                    if c.get("name") and c.get("value") is not None:
                        dom = c.get("domain") or parsed_base.hostname or ""
                        pw_cookies.append(
                            {
                                "name": str(c["name"]),
                                "value": str(c["value"]),
                                "domain": dom,
                                "path": str(c.get("path") or "/"),
                            }
                        )
                if pw_cookies:
                    try:
                        context.add_cookies(pw_cookies)
                    except Exception:
                        pass

            if seed_bearer_token:
                report.captured_bearer_token = seed_bearer_token
                tok_js = json.dumps(seed_bearer_token)
                context.add_init_script(
                    f"""
                    try {{
                        if (!localStorage.getItem('access_token')) localStorage.setItem('access_token', {tok_js});
                        if (!localStorage.getItem('token')) localStorage.setItem('token', {tok_js});
                    }} catch (e) {{}}
                    """
                )

            page = context.new_page()

            def _record_request(req: Any, aborted: bool = False) -> Optional[Tuple[str, str]]:
                u = req.url
                parsed_u = urllib.parse.urlparse(u)
                u_origin = f"{parsed_u.scheme}://{parsed_u.netloc}"
                rtype = req.resource_type

                if rtype == "script" and u_origin == base_origin:
                    report.loaded_script_urls.add(u)
                    return None

                if rtype in NON_API_RESOURCE_TYPES:
                    return None

                p_only = parsed_u.path or "/"
                if p_only.lower().startswith(("/cdn-cgi/", "/__vite", "/@vite", "/sockjs-node", "/favicon")):
                    return None
                if any(p_only.lower().endswith(ext) for ext in STATIC_EXTS):
                    return None

                # Track cross-origin API backends (e.g. SPA on :8501 calling API on :8000 or api.example.com)
                if u_origin != base_origin:
                    if rtype in ("xhr", "fetch"):
                        report.external_origins_seen.add(u_origin)
                    return None

                # Capture live auth headers emitted by frontend JS interceptors
                hdrs = req.headers or {}
                for hk, hv in hdrs.items():
                    hlow = hk.lower()
                    if hlow in AUTH_HEADER_CANDIDATES and hv:
                        report.captured_auth_headers[hk] = hv
                        if hlow == "authorization" and hv.lower().startswith("bearer "):
                            report.captured_bearer_token = hv[7:].strip()

                if rtype not in ("xhr", "fetch") and not p_only.startswith(("/api/", "/v1/", "/v2/", "/v3/", "/v4/", "/graphql")):
                    return None

                mth = req.method.upper()
                norm_p, p_params = _generalize_runtime_path(p_only)
                q_dict = dict(urllib.parse.parse_qsl(parsed_u.query, keep_blank_values=True))
                ct = hdrs.get("content-type")
                if ct:
                    ct = ct.split(";", 1)[0].strip().lower()

                body_sample: Any = None
                raw_post = req.post_data
                if raw_post:
                    try:
                        body_sample = json.loads(raw_post)
                    except Exception:
                        if ct == "application/x-www-form-urlencoded":
                            body_sample = dict(urllib.parse.parse_qsl(raw_post, keep_blank_values=True))
                        else:
                            body_sample = raw_post[:500]

                key = (mth, norm_p)
                rec = report.captured_calls.get(key)
                if rec is None:
                    rec = CdpCapturedCall(
                        method=mth,
                        norm_path=norm_p,
                        concrete_path=p_only,
                        path_params=p_params,
                        query_params=q_dict,
                        request_content_type=ct,
                        request_body_sample=body_sample,
                        aborted_by_firewall=aborted,
                    )
                    report.captured_calls[key] = rec
                else:
                    rec.query_params.update(q_dict)
                    if body_sample is not None and rec.request_body_sample is None:
                        rec.request_body_sample = body_sample
                    if ct and not rec.request_content_type:
                        rec.request_content_type = ct
                return key

            def _firewall_handler(route: Any) -> None:
                req = route.request
                mth = req.method.upper()
                parsed_u = urllib.parse.urlparse(req.url)
                p_only = parsed_u.path or "/"

                if firewall_armed and req.resource_type in ("xhr", "fetch"):
                    is_mutation = mth in ("PUT", "DELETE", "PATCH") or (
                        mth == "POST" and not _is_safe_readonly_post(p_only, req.post_data)
                    )
                    if is_mutation:
                        _record_request(req, aborted=True)
                        route.abort("blockedbyclient")
                        return

                _record_request(req, aborted=False)
                route.continue_()

            def _on_response(resp: Any) -> None:
                try:
                    req = resp.request
                    if req.resource_type not in ("xhr", "fetch"):
                        return
                    parsed_u = urllib.parse.urlparse(resp.url)
                    if f"{parsed_u.scheme}://{parsed_u.netloc}" != base_origin:
                        return
                    norm_p, _ = _generalize_runtime_path(parsed_u.path or "/")
                    key = (req.method.upper(), norm_p)
                    rec = report.captured_calls.get(key)
                    if rec is None:
                        return
                    rec.response_status = resp.status
                    ct = (resp.headers.get("content-type") or "").lower()
                    if 200 <= resp.status < 300 and "json" in ct and rec.response_json_sample is None:
                        rec.response_json_sample = resp.json()
                    # Also capture login access_token if login happened natively inside browser
                    if "login" in norm_p.lower() and isinstance(rec.response_json_sample, dict):
                        tok = rec.response_json_sample.get("access_token") or rec.response_json_sample.get("token")
                        if isinstance(tok, str) and tok.strip():
                            report.captured_bearer_token = tok.strip()
                except Exception:
                    pass

            page.route("**/*", _firewall_handler)
            page.on("response", _on_response)

            # 1. Navigate to base_url
            try:
                page.goto(base_url + "/", wait_until="networkidle", timeout=timeout_ms)
            except Exception:
                try:
                    page.goto(base_url + "/", wait_until="domcontentloaded", timeout=timeout_ms)
                    page.wait_for_timeout(1200)
                except Exception as nav_exc:
                    report.error = f"initial_goto_failed: {nav_exc}"
                    browser.close()
                    return report

            report.available = True
            report.visited_routes.append("/")

            # 2. If credentials provided and page shows a password input (not yet authenticated), perform native DOM form login (no coordinates!)
            if username and password and not seed_bearer_token:
                try:
                    pwd_loc = page.locator("input[type='password']")
                    if pwd_loc.count() > 0 and pwd_loc.first.is_visible():
                        user_loc = page.locator(
                            "input[name*='user' i], input[name*='login' i], input[name*='account' i], input[id*='user' i], input[type='text'], input[type='email']"
                        )
                        if user_loc.count() > 0:
                            user_loc.first.fill(username, timeout=3000)
                            pwd_loc.first.fill(password, timeout=3000)
                            submit_loc = page.locator("button[type='submit'], input[type='submit'], button:has-text('登录'), button:has-text('Sign in'), button:has-text('Login')")
                            if submit_loc.count() > 0:
                                submit_loc.first.click(timeout=3000)
                            else:
                                pwd_loc.first.press("Enter")
                            try:
                                # Wait for either URL navigation away from /login OR password field disappearing
                                page.locator("input[type='password']").first.wait_for(state="detached", timeout=6000)
                            except Exception:
                                pass
                            try:
                                page.wait_for_load_state("networkidle", timeout=5000)
                            except Exception:
                                page.wait_for_timeout(1200)
                            report.login_performed = True
                except Exception:
                    pass

            # Arm the zero-mutation write firewall now that authentication is complete!
            firewall_armed = True

            # Extract any JWT token stored in localStorage / sessionStorage
            try:
                storage_tok = page.evaluate(
                    """(keys) => {
                        for (const store of [window.localStorage, window.sessionStorage]) {
                            if (!store) continue;
                            for (const k of keys) {
                                const v = store.getItem(k);
                                if (v && typeof v === 'string' && v.length > 12) return v;
                            }
                        }
                        return null;
                    }""",
                    list(TOKEN_STORAGE_KEYS),
                )
                if isinstance(storage_tok, str) and storage_tok.strip() and not storage_tok.strip().startswith("{"):
                    report.captured_bearer_token = report.captured_bearer_token or storage_tok.strip()
            except Exception:
                pass

            report.final_html = page.content()
            report.final_url = page.url

            # 3. Extract in-memory SPA router routes (Vue Router, Next.js, DOM links) + L2 AST routes
            discovered_routes: List[str] = []
            try:
                mem_routes = page.evaluate(
                    """() => {
                        const out = new Set();
                        // 1. DOM internal links
                        document.querySelectorAll('a[href]').forEach(a => {
                            const h = a.getAttribute('href') || '';
                            if (h.startsWith('/') && !h.startsWith('//')) out.add(h.split('#')[0]);
                        });
                        // 2. Vue Router 3/4 mounted on #app / #root
                        for (const sel of ['#app', '#root', 'body > div']) {
                            const el = document.querySelector(sel);
                            if (!el) continue;
                            const vr = (el.__vue_app__ && el.__vue_app__.config && el.__vue_app__.config.globalProperties && el.__vue_app__.config.globalProperties.$router)
                                || (el.__vue__ && el.__vue__.$router);
                            if (vr && typeof vr.getRoutes === 'function') {
                                vr.getRoutes().forEach(r => { if (r.path && !r.path.includes(':')) out.add(r.path); });
                            }
                        }
                        // 3. Next.js __NEXT_DATA__
                        if (window.__NEXT_DATA__ && window.__NEXT_DATA__.page) {
                            out.add(window.__NEXT_DATA__.page);
                        }
                        return Array.from(out);
                    }"""
                )
                if isinstance(mem_routes, list):
                    for mr in mem_routes:
                        if isinstance(mr, str) and mr not in discovered_routes:
                            discovered_routes.append(mr)
            except Exception:
                pass

            for cr in candidate_spa_routes or []:
                if cr not in discovered_routes:
                    discovered_routes.append(cr)

            # Filter and traverse up to `max_routes` safe routes to trigger lazy chunks & read-only page queries
            visited_set = {"/", urllib.parse.urlparse(report.final_url).path or "/"}
            for r_path in discovered_routes:
                if len(report.visited_routes) >= max_routes:
                    break
                clean_rp = r_path.strip()
                if not clean_rp.startswith("/") or clean_rp in visited_set:
                    continue
                low_rp = clean_rp.lower()
                if any(kw in low_rp for kw in DANGEROUS_ROUTE_KEYWORDS) or any(low_rp.endswith(ext) for ext in STATIC_EXTS):
                    continue
                visited_set.add(clean_rp)
                try:
                    page.goto(base_url + clean_rp, wait_until="networkidle", timeout=5000)
                except Exception:
                    try:
                        page.wait_for_timeout(700)
                    except Exception:
                        pass
                report.visited_routes.append(clean_rp)

            # Collect all script tags present after route traversal
            try:
                dom_scripts = page.evaluate(
                    "() => Array.from(document.querySelectorAll('script[src]')).map(s => s.src)"
                )
                for su in dom_scripts or []:
                    if isinstance(su, str) and su.startswith(base_origin):
                        report.loaded_script_urls.add(su)
            except Exception:
                pass

            # Export multi-path browser cookies
            for ck in context.cookies():
                report.captured_cookies.append(
                    {
                        "name": str(ck.get("name", "")),
                        "value": str(ck.get("value", "")),
                        "domain": str(ck.get("domain", "")),
                        "path": str(ck.get("path", "/")),
                    }
                )

            browser.close()
    except Exception as exc:
        report.error = str(exc)

    return report
