"""Layer-2 Compiler-Grade JS/ESM/Webpack/Vite AST Dataflow API & Route Extractor.

Replaces brittle regular-expression scraping with a real `tree-sitter-javascript` AST compiler pass:
1. Module Dependency Graph Expansion:
   - Static ESM `import ... from "./chunk.js"` & `export ... from "./chunk.js"`
   - Dynamic `import("./Page-xxx.js")`
   - Vite `__vite__mapDeps` asset manifests (`["assets/Foo-xxx.js", ...]`)
   - Webpack chunk ID->hash URL builders (`"assets/" + ({0:"a",1:"b"}[e]) + ".js"`)
2. Intra-/Inter-Module Symbol & Constant Propagation:
   - `const API_BASE = "/api/v1"` / `window._ctxPath`
   - Axios / Ky / Custom HTTP client instances (`const http = axios.create({ baseURL: API_BASE })`)
   - Wrapper helper functions (`function req(url, opts) { return http.request({ url, ...opts }) }`)
   - Service object methods (`const api = { history: (p) => http.get("/logs/history", { params: p }) }`)
     and cross-call-site query/body object property inference (`api.history({ start_date, end_date })`!).
3. Universal HTTP Call-Site Normalization:
   - `axios`/`http` `.get/.post/.put/.delete/.patch/.request`
   - `fetch(url, { method, headers, body: JSON.stringify({...}) })`
   - `$.ajax({ url, type, data, contentType })` / `$.get` / `$.post` / `$.getJSON`
   - `XMLHttpRequest.prototype.open(method, url)`
   - `new EventSource(url)` / `new WebSocket(url)`
   - `new URLSearchParams({...})` URL builders
   - Binary `new FormData()` + `fd.append("file", ...)` taint tracking -> `multipart/form-data`
4. SPA Client Router Tree Extraction:
   - React Router (`<Route path="...">`, `createBrowserRouter([{ path: "..." }])`)
   - Vue Router (`routes: [{ path: "/admin", children: [{ path: "users" }] }]`)
"""
from __future__ import annotations

import re
import urllib.parse
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

import tree_sitter
import tree_sitter_javascript

_JS_LANGUAGE = tree_sitter.Language(tree_sitter_javascript.language())

HTTP_METHODS = {"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"}

NON_API_ASSET_EXTS = (
    ".js", ".mjs", ".cjs", ".css", ".less", ".scss", ".map",
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp",
    ".woff", ".woff2", ".ttf", ".eot", ".mp3", ".mp4", ".webm",
)

IGNORED_OBJECT_KEYS = {
    "params", "headers", "responseType", "timeout", "withCredentials",
    "signal", "cancelToken", "onUploadProgress", "onDownloadProgress",
    "validateStatus", "transformRequest", "transformResponse", "baseURL",
    "method", "url", "type", "data", "body", "credentials", "mode", "cache",
    "queryKey", "queryFn", "mutationFn", "enabled", "refetchInterval", "staleTime",
    "onSuccess", "onError", "onSettled",
}


@dataclass
class AstEndpointRecord:
    method: str
    path: str
    source_kind: str  # e.g. "ast_axios", "ast_fetch", "ast_jquery", "ast_xhr", "ast_url_builder"
    query_fields: List[str] = field(default_factory=list)
    body_fields: List[str] = field(default_factory=list)
    multipart_fields: List[str] = field(default_factory=list)
    accepts_json_object: bool = False
    request_content_type: Optional[str] = None
    summary_hint: str = ""


@dataclass
class AstBundleAnalysis:
    chunk_urls: Set[str] = field(default_factory=set)
    spa_routes: Set[str] = field(default_factory=set)
    endpoints: Dict[Tuple[str, str], AstEndpointRecord] = field(default_factory=dict)
    exported_api_objects: Dict[str, Dict[str, Tuple[str, str, str]]] = field(default_factory=dict)
    # maps export_alias -> { method_name: (http_method, norm_path, param_role 'query'|'body') }


def _node_text(source: bytes, node: Optional[tree_sitter.Node]) -> str:
    if node is None:
        return ""
    return source[node.start_byte : node.end_byte].decode("utf-8", errors="ignore")


def _unquote_js_string(raw: str) -> str:
    if len(raw) >= 2 and raw[0] in ('"', "'", "`") and raw[-1] == raw[0]:
        return raw[1:-1]
    return raw


def _is_plausible_api_path(path: str, *, from_explicit_http_call: bool) -> bool:
    if not path or not path.startswith("/") or path.startswith("//"):
        return False
    clean = path.split("?", 1)[0].strip()
    if len(clean) < 2 or " " in clean or "\n" in clean or "<" in clean or ">" in clean:
        return False
    low = clean.lower()
    if low.startswith(("/cdn-cgi/", "/__vite", "/@vite", "/sockjs-node", "/favicon")):
        return False
    if any(low.endswith(ext) for ext in NON_API_ASSET_EXTS):
        return False
    if low in ("/", "/login", "/logout"):
        return from_explicit_http_call and low != "/"
    # Exclude pure regex literals that tree-sitter shouldn't pass anyway, or single-char noise
    if clean.count("{") != clean.count("}"):
        return False
    if from_explicit_http_call:
        return True
    # For URL builder strings (not direct .get/.post/fetch), require clear API prefix/suffix
    return (
        low.startswith(("/api/", "/v1/", "/v2/", "/v3/", "/v4/", "/rest/", "/seeyon/rest/", "/graphql", "/web/rest/"))
        or low.endswith((".json", ".do", "/graphql"))
    )


def _join_base_and_path(base_prefix: str, sub_path: str) -> str:
    b = base_prefix.strip()
    s = sub_path.strip()
    if not b:
        return s
    if s.startswith(("http://", "https://")):
        parsed = urllib.parse.urlparse(s)
        return parsed.path or "/"
    if b.startswith(("http://", "https://")):
        b_path = urllib.parse.urlparse(b).path.rstrip("/")
    else:
        b_path = ("/" + b.strip("/")) if b.strip("/") else ""
    if not s.startswith("/"):
        s = "/" + s
    if b_path and (s == b_path or s.startswith(b_path + "/")):
        return s
    return f"{b_path}{s}" if b_path else s


def _normalize_placeholders(raw_path: str) -> str:
    """Normalize Express `:id`, concrete numeric/UUID segments, and anonymous `{param}` slots into clean OpenAPI `{id}` placeholders."""
    p = raw_path.split("?", 1)[0].split("#", 1)[0]
    p = p.replace(":version", "v4")
    p = re.sub(r":([A-Za-z_][A-Za-z0-9_]*)", r"{\1}", p)
    p = re.sub(r"\{param\}", "{id}", p)
    # Generalize concrete numeric IDs / UUIDs in hardcoded fetch URLs (`/posts/1/comments` -> `/posts/{id}/comments`), preserving `/v1`, `/v2`, `/v3`, `/v4`
    segs = p.split("/")
    norm_segs: List[str] = []
    for s in segs:
        if re.fullmatch(r"\d{1,19}", s) or re.fullmatch(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", s):
            norm_segs.append("{id}")
        else:
            norm_segs.append(s)
    p = "/".join(norm_segs)
    # Deduplicate repeated `{id}` in nested routes: `/teams/{id}/members/{id}` -> `/teams/{id}/members/{id_2}`
    seen: Dict[str, int] = {}

    def _dedup(m: re.Match[str]) -> str:
        nm = m.group(1)
        cnt = seen.get(nm, 0) + 1
        seen[nm] = cnt
        return f"{{{nm}}}" if cnt == 1 else f"{{{nm}_{cnt}}}"

    p = re.sub(r"\{([A-Za-z0-9_]+)\}", _dedup, p)
    p = re.sub(r"/{2,}", "/", p)
    if len(p) > 1 and p.endswith("/"):
        p = p.rstrip("/")
    if p.startswith("/rest/"):
        p = f"/seeyon{p}"
    return p


def _placeholder_for_ast_expr(source: bytes, expr: tree_sitter.Node) -> str:
    """Derive a meaningful placeholder name from a JS template/concat expression (`${userId}`, `${encodeURIComponent(name)}`)."""
    txt = _node_text(source, expr).strip()
    idents = [
        x
        for x in re.findall(r"[A-Za-z_][A-Za-z0-9_]*", txt)
        if x not in ("encodeURIComponent", "encodeURI", "String", "Number", "trim", "toString", "window", "this", "props", "state")
    ]
    cand = idents[-1] if idents else ""
    if len(cand) <= 2 or cand.isdigit():
        return "{id}"
    return "{" + cand + "}"


def _eval_url_ast_node(
    source: bytes,
    node: Optional[tree_sitter.Node],
    consts: Dict[str, str],
    depth: int = 0,
) -> Optional[str]:
    """Evaluate a JS AST expression (string, template_string, binary `+`, `.concat()`, identifier) into a URL template."""
    if node is None or depth > 8:
        return None
    ntype = node.type

    if ntype == "parenthesized_expression":
        for ch in node.named_children:
            return _eval_url_ast_node(source, ch, consts, depth + 1)

    if ntype == "string":
        return _unquote_js_string(_node_text(source, node))

    if ntype == "template_string":
        # Walk raw byte slices + template_substitution children in exact source order
        out: List[str] = []
        cursor = node.start_byte + 1  # skip opening `
        end_b = node.end_byte - 1     # skip closing `
        for ch in node.children:
            if ch.type == "template_substitution":
                if ch.start_byte > cursor:
                    out.append(source[cursor : ch.start_byte].decode("utf-8", errors="ignore"))
                inner = ch.named_children[0] if ch.named_children else None
                sub_val = _eval_url_ast_node(source, inner, consts, depth + 1) if inner else None
                if sub_val is not None and (sub_val.startswith("/") or "http" in sub_val):
                    out.append(sub_val)
                else:
                    # Check if substitution is `new URLSearchParams(...)` query suffix
                    inner_txt = _node_text(source, inner)
                    if "URLSearchParams" in inner_txt:
                        out.append("")
                    else:
                        out.append(_placeholder_for_ast_expr(source, inner or ch))
                cursor = ch.end_byte
        if end_b > cursor:
            out.append(source[cursor:end_b].decode("utf-8", errors="ignore"))
        return "".join(out)

    if ntype == "identifier":
        ident = _node_text(source, node)
        if ident in consts:
            return consts[ident]
        if ident in ("_ctxPath", "ctxPath", "contextPath", "contextpath", "BASE_URL"):
            return ""
        return None

    if ntype == "member_expression":
        mem_txt = _node_text(source, node)
        if mem_txt in consts:
            return consts[mem_txt]
        if any(mem_txt.endswith(s) for s in ("location.origin", "_ctxPath", "seeyonPath", "baseURL", "apiBase")):
            return consts.get(mem_txt.split(".")[-1], "")
        return None

    if ntype == "binary_expression":
        op_node = node.child_by_field_name("operator")
        if op_node is not None and _node_text(source, op_node) == "+":
            left = node.child_by_field_name("left")
            right = node.child_by_field_name("right")
            lv = _eval_url_ast_node(source, left, consts, depth + 1)
            rv = _eval_url_ast_node(source, right, consts, depth + 1)
            if lv is not None and rv is not None:
                return lv + rv
            if lv is not None and lv.startswith("/"):
                r_txt = _node_text(source, right)
                if "URLSearchParams" in r_txt or lv.endswith("?"):
                    return lv.split("?", 1)[0]
                return lv + (_placeholder_for_ast_expr(source, right) if right else "{id}")
            if rv is not None and rv.startswith("/"):
                # e.g. `window.origin + "/api/items"` or `API_HOST + "/api/items"`
                return rv
        return None

    if ntype == "call_expression":
        fn = node.child_by_field_name("function")
        args = node.child_by_field_name("arguments")
        # Handle Babel `"".concat("/api/", id, "/detail")`
        if fn is not None and fn.type == "member_expression":
            prop = fn.child_by_field_name("property")
            obj = fn.child_by_field_name("object")
            if _node_text(source, prop) == "concat" and args is not None:
                base_s = _eval_url_ast_node(source, obj, consts, depth + 1)
                if base_s is None:
                    base_s = ""
                parts = [base_s]
                for arg in args.named_children:
                    av = _eval_url_ast_node(source, arg, consts, depth + 1)
                    parts.append(av if av is not None else _placeholder_for_ast_expr(source, arg))
                joined = "".join(parts)
                return joined if "/" in joined else None
        return None

    if ntype == "ternary_expression":
        cons = node.child_by_field_name("consequence")
        alt = node.child_by_field_name("alternative")
        return _eval_url_ast_node(source, cons, consts, depth + 1) or _eval_url_ast_node(source, alt, consts, depth + 1)

    return None


def _extract_object_keys_ast(source: bytes, obj_node: Optional[tree_sitter.Node]) -> Tuple[List[str], Dict[str, tree_sitter.Node]]:
    """Return `(property_names, property_value_nodes)` from an AST `object` literal."""
    keys: List[str] = []
    val_map: Dict[str, tree_sitter.Node] = {}
    if obj_node is None or obj_node.type != "object":
        return keys, val_map
    for ch in obj_node.named_children:
        if ch.type == "pair":
            k_node = ch.child_by_field_name("key")
            v_node = ch.child_by_field_name("value")
            k_txt = _unquote_js_string(_node_text(source, k_node)).strip()
            if k_txt and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_\-]*", k_txt):
                if k_txt not in keys:
                    keys.append(k_txt)
                if v_node is not None:
                    val_map[k_txt] = v_node
        elif ch.type == "shorthand_property_identifier":
            k_txt = _node_text(source, ch).strip()
            if k_txt and k_txt not in keys:
                keys.append(k_txt)
                val_map[k_txt] = ch
    return keys, val_map


class JsAstAnalyzer:
    """Stateful cross-chunk JS AST analyzer for a single target origin."""

    def __init__(self, base_url: str) -> None:
        self.base_url = base_url.rstrip("/")
        self.parser = tree_sitter.Parser(_JS_LANGUAGE)
        # Cross-chunk symbol table: module_url -> { exported_name -> { method_name: (http_m, norm_path, role) } }
        self.module_exports: Dict[str, Dict[str, Dict[str, Tuple[str, str, str]]]] = {}
        self.endpoints: Dict[Tuple[str, str], AstEndpointRecord] = {}
        self.chunk_urls: Set[str] = set()
        self.spa_routes: Set[str] = set()

    def _record_endpoint(
        self,
        method: str,
        raw_path: str,
        *,
        base_prefix: str = "",
        source_kind: str = "ast_http",
        from_explicit_http_call: bool = True,
        query_fields: Optional[Iterable[str]] = None,
        body_fields: Optional[Iterable[str]] = None,
        multipart_fields: Optional[Iterable[str]] = None,
        accepts_json_object: bool = False,
        request_content_type: Optional[str] = None,
    ) -> Optional[Tuple[str, str]]:
        m = method.upper().strip()
        if m not in HTTP_METHODS:
            return None
        joined = _join_base_and_path(base_prefix, raw_path)
        if joined.startswith(("http://", "https://")):
            if not joined.startswith(self.base_url):
                return None
            joined = urllib.parse.urlparse(joined).path or "/"
        norm_p = _normalize_placeholders(joined)
        if not _is_plausible_api_path(norm_p, from_explicit_http_call=from_explicit_http_call):
            return None

        key = (m, norm_p)
        rec = self.endpoints.get(key)
        if rec is None:
            rec = AstEndpointRecord(
                method=m,
                path=norm_p,
                source_kind=source_kind,
                request_content_type=request_content_type,
            )
            self.endpoints[key] = rec

        for qf in query_fields or []:
            if qf not in IGNORED_OBJECT_KEYS and qf not in rec.query_fields:
                rec.query_fields.append(qf)
        for bf in body_fields or []:
            if bf not in IGNORED_OBJECT_KEYS and bf not in rec.body_fields:
                rec.body_fields.append(bf)
        for mf in multipart_fields or []:
            if mf not in rec.multipart_fields:
                rec.multipart_fields.append(mf)
        if accepts_json_object:
            rec.accepts_json_object = True
        if request_content_type and not rec.request_content_type:
            rec.request_content_type = request_content_type
        return key

    def analyze_script(self, js_text: str, script_url: str) -> None:
        if not js_text or not js_text.strip():
            return
        src = js_text.encode("utf-8", errors="ignore")
        tree = self.parser.parse(src)
        root = tree.root_node

        consts: Dict[str, str] = {}
        axios_instances: Dict[str, str] = {}  # var_name -> baseURL prefix
        formdata_vars: Dict[str, List[str]] = {}  # var_name -> appended field names
        local_service_objs: Dict[str, Dict[str, Tuple[str, str, str]]] = {}  # var_name -> { fn_name: (mth, path, role) }
        imported_service_objs: Dict[str, Dict[str, Tuple[str, str, str]]] = {}  # local_var -> { fn_name: (mth, path, role) }
        wrapper_fns: Dict[str, str] = {}  # fn_name -> baseURL prefix (for custom `request(url, opts)` wrappers)
        export_map: Dict[str, str] = {}  # exported_alias -> local_identifier

        # Extract Vite `__vite__mapDeps` asset manifest arrays & Webpack chunk hash maps
        for asset_m in re.findall(r'["\']((?:\./|/)?assets/[A-Za-z0-9_.\-]+\.js)["\']', js_text):
            u = urllib.parse.urljoin(script_url, asset_m)
            if u.startswith(self.base_url):
                self.chunk_urls.add(u)

        # Pass 1: Collect imports, exports, string constants, FormData instances, and Axios instances
        stack: List[tree_sitter.Node] = [root]
        all_nodes: List[tree_sitter.Node] = []
        while stack:
            n = stack.pop()
            all_nodes.append(n)
            # Push children in reverse so `all_nodes` is pre-order
            for ch in reversed(n.children):
                stack.append(ch)

        for n in all_nodes:
            nt = n.type
            if nt in ("import_statement", "export_statement"):
                src_node = n.child_by_field_name("source")
                if src_node is not None and src_node.type == "string":
                    rel = _unquote_js_string(_node_text(src, src_node))
                    if rel.endswith(".js") or rel.startswith(("./", "../", "/")):
                        mod_url = urllib.parse.urljoin(script_url, rel if rel.endswith(".js") else rel)
                        if mod_url.startswith(self.base_url):
                            self.chunk_urls.add(mod_url)
                        # Link imported aliases to previously analyzed module exports!
                        if nt == "import_statement" and mod_url in self.module_exports:
                            mod_exp = self.module_exports[mod_url]
                            for spec_n in n.descendants_of_type("import_specifier") if hasattr(n, "descendants_of_type") else []:
                                pass
                            # Manual walk for import_specifier (`import { aU as Oe }`)
                            sub_q = [n]
                            while sub_q:
                                sn = sub_q.pop()
                                if sn.type == "import_specifier":
                                    orig = _node_text(src, sn.child_by_field_name("name"))
                                    alias = _node_text(src, sn.child_by_field_name("alias")) or orig
                                    if orig in mod_exp:
                                        imported_service_objs[alias] = mod_exp[orig]
                                else:
                                    sub_q.extend(sn.children)
                elif nt == "export_statement":
                    sub_q = [n]
                    while sub_q:
                        sn = sub_q.pop()
                        if sn.type == "export_specifier":
                            local_nm = _node_text(src, sn.child_by_field_name("name"))
                            exp_nm = _node_text(src, sn.child_by_field_name("alias")) or local_nm
                            if local_nm and exp_nm:
                                export_map[exp_nm] = local_nm
                        else:
                            sub_q.extend(sn.children)

            elif nt == "variable_declarator":
                name_n = n.child_by_field_name("name")
                val_n = n.child_by_field_name("value")
                if name_n is not None and name_n.type == "identifier" and val_n is not None:
                    vname = _node_text(src, name_n)
                    if val_n.type in ("string", "template_string", "binary_expression"):
                        sval = _eval_url_ast_node(src, val_n, consts)
                        if sval is not None and len(sval) <= 160:
                            consts[vname] = sval
                    elif val_n.type == "new_expression":
                        ctor = _node_text(src, val_n.child_by_field_name("constructor"))
                        if ctor == "FormData":
                            formdata_vars.setdefault(vname, [])
                    elif val_n.type == "call_expression":
                        fn_n = val_n.child_by_field_name("function")
                        args_n = val_n.child_by_field_name("arguments")
                        fn_txt = _node_text(src, fn_n)
                        # Detect `axios.create({ baseURL: "/api" })` or `Ft.create({ baseURL: ... })`
                        if fn_txt.endswith(".create") and args_n is not None and args_n.named_children:
                            first_arg = args_n.named_children[0]
                            if first_arg.type == "object":
                                _, kv = _extract_object_keys_ast(src, first_arg)
                                if "baseURL" in kv:
                                    b_val = _eval_url_ast_node(src, kv["baseURL"], consts)
                                    if b_val is not None:
                                        axios_instances[vname] = b_val
                                elif "prefixUrl" in kv:  # ky.create({ prefixUrl: '/api' })
                                    b_val = _eval_url_ast_node(src, kv["prefixUrl"], consts)
                                    if b_val is not None:
                                        axios_instances[vname] = b_val

            elif nt == "call_expression":
                fn_n = n.child_by_field_name("function")
                args_n = n.child_by_field_name("arguments")
                if fn_n is not None and fn_n.type == "import" and args_n is not None and args_n.named_children:
                    rel = _eval_url_ast_node(src, args_n.named_children[0], consts)
                    if rel and (rel.endswith(".js") or rel.startswith(("./", "../", "/"))):
                        cu = urllib.parse.urljoin(script_url, rel)
                        if cu.startswith(self.base_url):
                            self.chunk_urls.add(cu)
                # Track `formData.append("file", f)`
                elif fn_n is not None and fn_n.type == "member_expression" and args_n is not None and args_n.named_children:
                    obj_txt = _node_text(src, fn_n.child_by_field_name("object"))
                    prop_txt = _node_text(src, fn_n.child_by_field_name("property"))
                    if prop_txt == "append" and obj_txt in formdata_vars:
                        fk = _eval_url_ast_node(src, args_n.named_children[0], consts)
                        if fk and fk not in formdata_vars[obj_txt]:
                            formdata_vars[obj_txt].append(fk)

        # Pass 1.5: Detect custom HTTP wrapper functions (`function request(url, opts) { return _e.request(...) }` or `fetch(BASE + url, opts)`)
        for n in all_nodes:
            if n.type in ("function_declaration", "variable_declarator"):
                fn_name = ""
                body_n = None
                params_n = None
                if n.type == "function_declaration":
                    fn_name = _node_text(src, n.child_by_field_name("name"))
                    params_n = n.child_by_field_name("parameters")
                    body_n = n.child_by_field_name("body")
                else:
                    nm_n = n.child_by_field_name("name")
                    vl_n = n.child_by_field_name("value")
                    if nm_n is not None and vl_n is not None and vl_n.type in ("arrow_function", "function_expression"):
                        fn_name = _node_text(src, nm_n)
                        params_n = vl_n.child_by_field_name("parameters")
                        body_n = vl_n.child_by_field_name("body")
                if fn_name and body_n is not None and params_n is not None and len(params_n.named_children) >= 1:
                    b_txt = _node_text(src, body_n)
                    if len(b_txt) <= 600:
                        for inst, pref in axios_instances.items():
                            if f"{inst}(" in b_txt or f"{inst}.request(" in b_txt:
                                wrapper_fns[fn_name] = pref
                        if fn_name not in wrapper_fns and "fetch(" in b_txt:
                            # 1. Check literal prefix in `fetch("/api/" + e, ...)` or ``fetch(`/api/${e}`, ...)``
                            m_lit = re.search(r'fetch\s*\(\s*(?:["\'](/[A-Za-z0-9_/\-]+)["\']\s*\+|`(/(?:[A-Za-z0-9_/\-]+))\$\{)', b_txt)
                            if m_lit:
                                wrapper_fns[fn_name] = (m_lit.group(1) or m_lit.group(2) or "").rstrip("/")
                            else:
                                # 2. Check if body prefixes first param with a constant `fetch(API_BASE + url, ...)`
                                for cname, cval in consts.items():
                                    if cval.startswith("/") and f"{cname}" in b_txt:
                                        wrapper_fns[fn_name] = cval.rstrip("/")
                                        break

        # Helper to parse an HTTP call_expression and return `(method, norm_path, param_role)`
        def _inspect_http_call(call_n: tree_sitter.Node) -> Optional[Tuple[str, str, str]]:
            fn_n = call_n.child_by_field_name("function")
            args_n = call_n.child_by_field_name("arguments")
            if fn_n is None or args_n is None:
                return None
            named_args = args_n.named_children

            # Case A: `<obj>.<method>(...)`
            if fn_n.type == "member_expression":
                obj_txt = _node_text(src, fn_n.child_by_field_name("object"))
                prop_txt = _node_text(src, fn_n.child_by_field_name("property"))
                prop_low = prop_txt.lower()

                # A1: Axios / HTTP client `.get/.post/.put/.delete/.patch`
                if prop_low in ("get", "post", "put", "delete", "patch", "head", "options") and named_args:
                    is_known_http = (
                        obj_txt in axios_instances
                        or obj_txt.lower() in ("axios", "http", "https", "api", "client", "request", "service", "$http", "ky")
                        or obj_txt.endswith(("Api", "Client", "Http", "Service", "Axios"))
                    )
                    base_pref = axios_instances.get(obj_txt, "")
                    url_val = _eval_url_ast_node(src, named_args[0], consts)
                    if url_val and (is_known_http or url_val.startswith(("/api/", "/v1/", "/v2/", "/v3/", "/v4/", "/rest/", "/seeyon/", "/web/"))):
                        mth = prop_low.upper()
                        q_fields: List[str] = []
                        b_fields: List[str] = []
                        mp_fields: List[str] = []
                        accepts_obj = False
                        req_ct: Optional[str] = None
                        param_role = "query" if mth == "GET" else "body"

                        cfg_idx = 1 if mth in ("GET", "DELETE", "HEAD", "OPTIONS") else 2
                        if mth not in ("GET", "DELETE", "HEAD", "OPTIONS") and len(named_args) >= 2:
                            body_arg = named_args[1]
                            if body_arg.type == "object":
                                b_keys, _ = _extract_object_keys_ast(src, body_arg)
                                b_fields.extend(b_keys)
                            elif body_arg.type == "identifier":
                                b_var = _node_text(src, body_arg)
                                if b_var in formdata_vars:
                                    mp_fields.extend(formdata_vars[b_var] or ["file"])
                                    req_ct = "multipart/form-data"
                                else:
                                    accepts_obj = True
                            elif body_arg.type == "new_expression" and "FormData" in _node_text(src, body_arg):
                                mp_fields.append("file")
                                req_ct = "multipart/form-data"

                        if len(named_args) > cfg_idx and named_args[cfg_idx].type == "object":
                            _, cfg_kv = _extract_object_keys_ast(src, named_args[cfg_idx])
                            if "params" in cfg_kv:
                                p_node = cfg_kv["params"]
                                if p_node.type == "object":
                                    qk, _ = _extract_object_keys_ast(src, p_node)
                                    q_fields.extend(qk)
                                elif p_node.type == "identifier":
                                    param_role = "query"
                                else:
                                    qk = self._collect_nested_object_keys(src, p_node)
                                    q_fields.extend(qk)

                        rec_key = self._record_endpoint(
                            mth,
                            url_val,
                            base_prefix=base_pref,
                            source_kind="ast_axios",
                            from_explicit_http_call=True,
                            query_fields=q_fields,
                            body_fields=b_fields,
                            multipart_fields=mp_fields,
                            accepts_json_object=accepts_obj,
                            request_content_type=req_ct,
                        )
                        if rec_key:
                            return rec_key[0], rec_key[1], param_role

                # A2: Axios `.request({ url, method, params, data })` or jQuery `$.ajax({ url, type, data })`
                if prop_low in ("request", "ajax") and named_args and named_args[0].type == "object":
                    base_pref = axios_instances.get(obj_txt, "")
                    _, kv = _extract_object_keys_ast(src, named_args[0])
                    if "url" in kv:
                        url_val = _eval_url_ast_node(src, kv["url"], consts)
                        m_node = kv.get("method") or kv.get("type")
                        m_val = (_eval_url_ast_node(src, m_node, consts) or "GET").upper() if m_node else "GET"
                        if url_val:
                            qf: List[str] = []
                            bf: List[str] = []
                            if "params" in kv and kv["params"].type == "object":
                                qf, _ = _extract_object_keys_ast(src, kv["params"])
                            if "data" in kv and kv["data"].type == "object":
                                dk, _ = _extract_object_keys_ast(src, kv["data"])
                                if m_val == "GET":
                                    qf.extend(dk)
                                else:
                                    bf.extend(dk)
                            ct_val = None
                            if "contentType" in kv:
                                c_str = _eval_url_ast_node(src, kv["contentType"], consts) or ""
                                if "json" in c_str.lower():
                                    ct_val = "application/json"
                            elif prop_low == "ajax" and m_val != "GET":
                                ct_val = "application/x-www-form-urlencoded"
                            rec_key = self._record_endpoint(
                                m_val,
                                url_val,
                                base_prefix=base_pref,
                                source_kind="ast_jquery" if prop_low == "ajax" else "ast_axios",
                                from_explicit_http_call=True,
                                query_fields=qf,
                                body_fields=bf,
                                request_content_type=ct_val,
                            )
                            if rec_key:
                                return rec_key[0], rec_key[1], ("query" if m_val == "GET" else "body")

                # A3: jQuery `$.get(url, data)` / `$.post(url, data)` / `$.getJSON(url, data)`
                if obj_txt in ("$", "jQuery") and prop_low in ("get", "post", "getjson") and named_args:
                    url_val = _eval_url_ast_node(src, named_args[0], consts)
                    if url_val:
                        mth = "POST" if prop_low == "post" else "GET"
                        dk: List[str] = []
                        if len(named_args) >= 2 and named_args[1].type == "object":
                            dk, _ = _extract_object_keys_ast(src, named_args[1])
                        rec_key = self._record_endpoint(
                            mth,
                            url_val,
                            source_kind="ast_jquery",
                            from_explicit_http_call=True,
                            query_fields=dk if mth == "GET" else [],
                            body_fields=dk if mth == "POST" else [],
                            request_content_type="application/x-www-form-urlencoded" if mth == "POST" else None,
                        )
                        if rec_key:
                            return rec_key[0], rec_key[1], ("query" if mth == "GET" else "body")

                # A4: `xhr.open("POST", "/api/...")`
                if prop_low == "open" and len(named_args) >= 2:
                    m_val = (_eval_url_ast_node(src, named_args[0], consts) or "").upper()
                    url_val = _eval_url_ast_node(src, named_args[1], consts)
                    if m_val in HTTP_METHODS and url_val:
                        rec_key = self._record_endpoint(
                            m_val,
                            url_val,
                            source_kind="ast_xhr",
                            from_explicit_http_call=True,
                        )
                        if rec_key:
                            return rec_key[0], rec_key[1], ("query" if m_val == "GET" else "body")

            # Case B: Direct `fetch(url, opts)` or custom `request(url, opts)` wrapper
            elif fn_n.type == "identifier" and named_args:
                fn_nm = _node_text(src, fn_n)
                if fn_nm == "fetch" or fn_nm in wrapper_fns:
                    base_pref = wrapper_fns.get(fn_nm, "")
                    first_a = named_args[0]
                    if first_a.type == "object":
                        _, kv = _extract_object_keys_ast(src, first_a)
                        url_val = _eval_url_ast_node(src, kv.get("url"), consts)
                        m_val = (_eval_url_ast_node(src, kv.get("method"), consts) or "GET").upper()
                        bf: List[str] = []
                        qf: List[str] = []
                        if "data" in kv and kv["data"].type == "object":
                            bf, _ = _extract_object_keys_ast(src, kv["data"])
                        if "params" in kv and kv["params"].type == "object":
                            qf, _ = _extract_object_keys_ast(src, kv["params"])
                        if url_val:
                            rec_key = self._record_endpoint(
                                m_val, url_val, base_prefix=base_pref, source_kind="ast_wrapper",
                                from_explicit_http_call=True, query_fields=qf, body_fields=bf,
                            )
                            if rec_key:
                                return rec_key[0], rec_key[1], ("query" if m_val == "GET" else "body")
                    else:
                        url_val = _eval_url_ast_node(src, first_a, consts)
                        m_val = "GET"
                        bf = []
                        mp_f: List[str] = []
                        req_ct = None
                        if len(named_args) >= 2 and named_args[1].type == "object":
                            _, kv = _extract_object_keys_ast(src, named_args[1])
                            if "method" in kv:
                                m_val = (_eval_url_ast_node(src, kv["method"], consts) or "GET").upper()
                            if "body" in kv:
                                b_node = kv["body"]
                                b_txt = _node_text(src, b_node)
                                if b_node.type == "call_expression" and "JSON.stringify" in b_txt:
                                    b_args = b_node.child_by_field_name("arguments")
                                    if b_args and b_args.named_children and b_args.named_children[0].type == "object":
                                        bf, _ = _extract_object_keys_ast(src, b_args.named_children[0])
                                elif b_node.type == "identifier" and b_txt in formdata_vars:
                                    mp_f.extend(formdata_vars[b_txt] or ["file"])
                                    req_ct = "multipart/form-data"
                            if "data" in kv and kv["data"].type == "object":
                                bf, _ = _extract_object_keys_ast(src, kv["data"])
                        if url_val:
                            rec_key = self._record_endpoint(
                                m_val, url_val, base_prefix=base_pref, source_kind="ast_fetch",
                                from_explicit_http_call=True, body_fields=bf, multipart_fields=mp_f,
                                request_content_type=req_ct,
                            )
                            if rec_key:
                                return rec_key[0], rec_key[1], ("query" if m_val == "GET" else "body")
            return None

        # Pass 2: Extract all HTTP calls, service object maps (`const aU = { history: e => _e.get(...) }`), URL builders, and SPA routes
        for n in all_nodes:
            nt = n.type
            if nt == "call_expression":
                _inspect_http_call(n)

            elif nt == "new_expression":
                ctor = _node_text(src, n.child_by_field_name("constructor"))
                args_n = n.child_by_field_name("arguments")
                if ctor == "EventSource" and args_n and args_n.named_children:
                    u_val = _eval_url_ast_node(src, args_n.named_children[0], consts)
                    if u_val:
                        self._record_endpoint("GET", u_val, source_kind="ast_sse", from_explicit_http_call=True)

            elif nt in ("string", "template_string"):
                # Catch standalone `/api/...` URL builder literals (e.g. `exportUrl: e => "/api/logs/summary/export?" + ...`)
                u_val = _eval_url_ast_node(src, n, consts)
                if u_val and _is_plausible_api_path(u_val.split("?", 1)[0], from_explicit_http_call=False):
                    norm_u = _normalize_placeholders(u_val)
                    already = any(p == norm_u for (_, p) in self.endpoints)
                    if not already:
                        self._record_endpoint("GET", norm_u, source_kind="ast_url_literal", from_explicit_http_call=False)

            elif nt == "variable_declarator":
                # Map service objects: `const aU = { history: e => _e.get("/logs/history", {params: e}), exportUrl: e => "/api/..." }`
                nm_n = n.child_by_field_name("name")
                vl_n = n.child_by_field_name("value")
                if nm_n is not None and nm_n.type == "identifier" and vl_n is not None and vl_n.type == "object":
                    obj_var = _node_text(src, nm_n)
                    _, kv = _extract_object_keys_ast(src, vl_n)
                    svc_methods: Dict[str, Tuple[str, str, str]] = {}
                    for m_key, m_val_node in kv.items():
                        # Search inside `m_val_node` for a call_expression or `/api/...` URL builder
                        found_target: Optional[Tuple[str, str, str]] = None
                        sub_q = [m_val_node]
                        while sub_q and found_target is None:
                            sn = sub_q.pop()
                            if sn.type == "call_expression":
                                res = _inspect_http_call(sn)
                                if res:
                                    found_target = res
                                    break
                            elif sn.type in ("string", "template_string", "binary_expression"):
                                uv = _eval_url_ast_node(src, sn, consts)
                                if uv and _is_plausible_api_path(uv.split("?", 1)[0], from_explicit_http_call=False):
                                    rk = self._record_endpoint("GET", uv, source_kind="ast_url_builder", from_explicit_http_call=False)
                                    if rk:
                                        found_target = (rk[0], rk[1], "query")
                                        break
                            sub_q.extend(reversed(sn.children))
                        if found_target:
                            svc_methods[m_key] = found_target
                    if svc_methods:
                        local_service_objs[obj_var] = svc_methods

            elif nt == "object":
                # Extract SPA route paths from React Router / Vue Router objects: `{ path: "/admin/users", element: ... }` or `{ key: "/admin/approve", label: "目标审核" }`
                _, kv = _extract_object_keys_ast(src, n)
                if "path" in kv and any(k in kv for k in ("element", "component", "children", "redirect", "loader")):
                    rp = _eval_url_ast_node(src, kv["path"], consts)
                    if rp and not rp.startswith("*") and ":" not in rp and "{" not in rp:
                        clean_r = "/" + rp.strip("/") if rp != "/" else "/"
                        if not any(kw in clean_r.lower() for kw in ("logout", "delete", "remove")):
                            self.spa_routes.add(clean_r)
                elif "key" in kv and "label" in kv:
                    kp = _eval_url_ast_node(src, kv["key"], consts)
                    if kp and kp.startswith("/") and len(kp) > 1 and ":" not in kp:
                        if not any(kw in kp.lower() for kw in ("logout", "delete", "remove")):
                            self.spa_routes.add(kp)

        # Register exported service objects for cross-chunk import resolution!
        mod_exp_table: Dict[str, Dict[str, Tuple[str, str, str]]] = {}
        for exp_alias, local_nm in export_map.items():
            if local_nm in local_service_objs:
                mod_exp_table[exp_alias] = local_service_objs[local_nm]
        for local_nm, svc in local_service_objs.items():
            mod_exp_table.setdefault(local_nm, svc)
        if mod_exp_table:
            self.module_exports[script_url] = mod_exp_table

        # Pass 3: Cross-function Call-Site Argument Propagation!
        # e.g. `u.history({ start_date: ..., end_date: ..., ...a ? { project_name: a } : {} })`
        # or `g.mutate({ username, real_name, password, team_id })` / AntD `<Form.Item name="project_name">`
        combined_svcs = {**local_service_objs, **imported_service_objs}
        local_var_obj_keys: Dict[str, List[str]] = {}
        antd_form_fields: List[str] = []

        for n in all_nodes:
            if n.type == "object":
                _, kv = _extract_object_keys_ast(src, n)
                # Track AntD / React Hook Form field declarations: `{ name: "project_name", label: "项目" }`
                if "name" in kv and any(k in kv for k in ("label", "rules", "initialValue", "valuePropName")):
                    fnm = _eval_url_ast_node(src, kv["name"], consts)
                    if fnm and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", fnm) and fnm not in antd_form_fields:
                        antd_form_fields.append(fnm)
            elif n.type == "variable_declarator":
                nm_n = n.child_by_field_name("name")
                vl_n = n.child_by_field_name("value")
                if nm_n is not None and nm_n.type == "identifier" and vl_n is not None:
                    keys = self._collect_nested_object_keys(src, vl_n)
                    if keys:
                        local_var_obj_keys[_node_text(src, nm_n)] = keys

        # Resolve `svc.method(arg)` and `mutationFn: svc.create`
        for n in all_nodes:
            if n.type == "call_expression":
                fn_n = n.child_by_field_name("function")
                args_n = n.child_by_field_name("arguments")
                if fn_n is not None and fn_n.type == "member_expression" and args_n is not None:
                    obj_nm = _node_text(src, fn_n.child_by_field_name("object"))
                    mth_nm = _node_text(src, fn_n.child_by_field_name("property"))
                    if obj_nm in combined_svcs and mth_nm in combined_svcs[obj_nm]:
                        http_m, ep_path, role = combined_svcs[obj_nm][mth_nm]
                        if http_m == "DELETE" and len(args_n.named_children) <= 1:
                            continue
                        rec = self.endpoints.get((http_m, ep_path))
                        if rec is not None and args_n.named_children:
                            arg_node = args_n.named_children[-1] if http_m in ("PUT", "PATCH") and len(args_n.named_children) >= 2 else args_n.named_children[0]
                            inferred_keys: List[str] = []
                            if arg_node.type == "identifier":
                                anm = _node_text(src, arg_node)
                                # Only look up `local_var_obj_keys` if `anm` is more than 1 char OR not a common single-letter callback arg
                                if len(anm) >= 2 and anm in local_var_obj_keys:
                                    inferred_keys = local_var_obj_keys.get(anm, [])
                            else:
                                inferred_keys = self._collect_nested_object_keys(src, arg_node)
                            target_list = rec.query_fields if role == "query" else rec.body_fields
                            for ik in inferred_keys:
                                if ik not in IGNORED_OBJECT_KEYS and ik not in target_list:
                                    target_list.append(ik)
            elif n.type == "pair":
                # `mutationFn: fe.create` -> if this chunk defines AntD Form.Items and only 1 create/update mutation, link form fields if body_fields is empty
                k_txt = _unquote_js_string(_node_text(src, n.child_by_field_name("key")))
                v_n = n.child_by_field_name("value")
                if k_txt == "mutationFn" and v_n is not None and antd_form_fields:
                    v_txt = _node_text(src, v_n)
                    for obj_nm, svc_map in combined_svcs.items():
                        for mth_nm, (http_m, ep_path, role) in svc_map.items():
                            if f"{obj_nm}.{mth_nm}" in v_txt and role == "body" and mth_nm in ("create", "createUser", "createTeam"):
                                rec = self.endpoints.get((http_m, ep_path))
                                if rec is not None and not rec.body_fields:
                                    for fk in antd_form_fields:
                                        if fk not in ("confirm", "confirm_password") and fk not in rec.body_fields:
                                            rec.body_fields.append(fk)

    def _collect_nested_object_keys(self, src: bytes, expr_node: tree_sitter.Node) -> List[str]:
        """Collect object keys including spread conditionals (`{ start_date: a, ...(b ? { project_name: b } : {}) }`)."""
        found: List[str] = []
        sub_q = [expr_node]
        visited = 0
        while sub_q and visited < 80:
            sn = sub_q.pop()
            visited += 1
            if sn.type == "object":
                ks, _ = _extract_object_keys_ast(src, sn)
                for k in ks:
                    if k not in IGNORED_OBJECT_KEYS and k not in found:
                        found.append(k)
            # Don't descend into nested function callbacks inside `useMemo` beyond return expression
            for ch in reversed(sn.children):
                sub_q.append(ch)
        return found
