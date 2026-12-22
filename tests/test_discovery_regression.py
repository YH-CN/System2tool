"""Comprehensive regression suite covering every P0/P1/P2 item and all 6 regression checklist items."""
from __future__ import annotations

import datetime
import ipaddress
import json
import ssl
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any, Dict, List
from unittest.mock import patch

import click.testing
import httpx
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

import system2tool.adapters as adapters
import system2tool.generic_discover as gd
import system2tool.spec_runtime as sr


def _generate_self_signed_cert(cert_path: Path, key_path: Path) -> None:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(
            x509.SubjectAlternativeName(
                [x509.DNSName("localhost"), x509.IPAddress(ipaddress.IPv4Address("127.0.0.1"))]
            ),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )


class DiscoveryAndRuntimeRegressionTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_path = Path(self._tmp.name)
        self.specs_dir = self.tmp_path / "specs"
        self.session_dir = self.tmp_path / ".sessions"
        self.specs_dir.mkdir(parents=True, exist_ok=True)
        self.session_dir.mkdir(parents=True, exist_ok=True)

        self.p1 = patch.object(gd, "SPECS_DIR", self.specs_dir)
        self.p2 = patch.object(gd, "SESSION_DIR", self.session_dir)
        self.p3 = patch.object(sr, "SPECS_DIR", self.specs_dir)
        self.p4 = patch.object(sr, "SESSION_DIR", self.session_dir)
        for p in (self.p1, self.p2, self.p3, self.p4):
            p.start()

    def tearDown(self) -> None:
        for p in (self.p4, self.p3, self.p2, self.p1):
            p.stop()
        self._tmp.cleanup()

    def _patch_mock_transport(self, handler) -> Any:
        transport = httpx.MockTransport(handler)
        orig_client = httpx.Client

        def _client_factory(*args: Any, **kwargs: Any) -> httpx.Client:
            kwargs["transport"] = transport
            return orig_client(*args, **kwargs)

        return patch.object(httpx, "Client", side_effect=_client_factory)

    # ------------------------------------------------------------------
    # Checklist 1 + P1-1, P1-2, P1-3, P1-4, P1-6:
    # Empty directory -> 4 GETs pass (path-level id, header X-Team, cookie) + HEAD/OPTIONS traced
    # ------------------------------------------------------------------
    def test_01_openapi_six_ops_and_body_encodings(self) -> None:
        openapi_v1 = {
            "openapi": "3.0.3",
            "info": {"title": "Mock V1", "version": "1.0"},
            "paths": {
                "/items": {
                    "get": {
                        "tags": ["inventory"],
                        "parameters": [{"name": "q", "in": "query", "required": True, "schema": {"type": "string"}}],
                        "responses": {"200": {"description": "ok"}},
                    },
                    "head": {"responses": {"200": {"description": "head"}}},
                    "options": {"responses": {"200": {"description": "options"}}},
                },
                "/users/{uid}": {
                    "get": {
                        "tags": ["users"],
                        "parameters": [{"name": "uid", "in": "path", "required": True, "schema": {"type": "string"}}],
                        "responses": {"200": {"description": "ok"}},
                    }
                },
                "/items/{id}": {
                    "parameters": [{"name": "id", "in": "path", "required": True, "schema": {"type": "string"}}],
                    "get": {"tags": ["inventory"], "responses": {"200": {"description": "ok"}}},
                },
                "/report": {
                    "get": {
                        "tags": ["reports"],
                        "parameters": [
                            {"name": "X-Team", "in": "header", "required": True, "schema": {"type": "string"}},
                            {"name": "pref_unit", "in": "cookie", "required": True, "schema": {"type": "string"}},
                        ],
                        "responses": {"200": {"description": "ok"}},
                    }
                },
                "/bulk_tags": {
                    "post": {
                        "tags": ["inventory"],
                        "requestBody": {
                            "required": True,
                            "content": {"application/json": {"schema": {"type": "array", "items": {"type": "string"}}}},
                        },
                        "responses": {"200": {"description": "ok"}},
                    }
                },
                "/form_submit": {
                    "post": {
                        "tags": ["inventory"],
                        "requestBody": {
                            "required": True,
                            "content": {
                                "application/x-www-form-urlencoded": {
                                    "schema": {
                                        "type": "object",
                                        "properties": {"title": {"type": "string"}},
                                        "required": ["title"],
                                    }
                                }
                            },
                        },
                        "responses": {"200": {"description": "ok"}},
                    }
                },
                "/upload_avatar": {
                    "post": {
                        "tags": ["users"],
                        "requestBody": {
                            "required": True,
                            "content": {"multipart/form-data": {"schema": {"type": "object"}}},
                        },
                        "responses": {"200": {"description": "ok"}},
                    }
                },
            },
        }
        openapi_v2 = {
            "openapi": "3.0.3",
            "info": {"title": "Mock V2", "version": "2.0"},
            "paths": {
                "/audit_logs": {
                    "get": {"tags": ["audit"], "responses": {"200": {"description": "ok"}}},
                }
            },
        }

        request_log: List[httpx.Request] = []

        def mock_handler(request: httpx.Request) -> httpx.Response:
            request_log.append(request)
            p = request.url.path
            if p == "/openapi.json":
                return httpx.Response(200, json=openapi_v1)
            if p == "/api/openapi.json":
                return httpx.Response(200, json=openapi_v2)
            if p == "/" and request.method == "GET":
                return httpx.Response(200, text='<html><script src="/app.js"></script></html>')
            if p == "/app.js":
                return httpx.Response(
                    200,
                    text='axios.get("/api/v4/projects"); var mystery = "/api/v4/internal/do_magic";',
                )
            if p == "/items" and request.method == "GET":
                if request.url.params.get("q") == "5":
                    return httpx.Response(200, json={"matched": "items_q_5"})
                return httpx.Response(404, json={"error": "bad q"})
            if p == "/users/5" and request.method == "GET":
                return httpx.Response(200, json={"matched": "user_5"})
            if p == "/items/5" and request.method == "GET":
                return httpx.Response(200, json={"matched": "item_5"})
            if p == "/report" and request.method == "GET":
                # Header X-Team and cookie pref_unit must arrive in header/cookie, NOT in query string!
                cookie_hdr = request.headers.get("cookie", "")
                if (
                    request.headers.get("X-Team") == "5"
                    and "pref_unit=5" in cookie_hdr
                    and "X-Team" not in request.url.params
                    and "pref_unit" not in request.url.params
                ):
                    return httpx.Response(200, json={"matched": "report_5"})
                return httpx.Response(404, json={"error": "missing header or cookie"})
            if p == "/bulk_tags" and request.method == "POST":
                payload = json.loads(request.content.decode("utf-8"))
                if payload == ["a", "b"]:
                    return httpx.Response(200, json={"saved_list": payload})
                return httpx.Response(400, json={"error": "not raw list"})
            if p == "/form_submit" and request.method == "POST":
                ct = request.headers.get("content-type", "")
                if "application/x-www-form-urlencoded" in ct and b"title=hello" in request.content:
                    return httpx.Response(200, json={"form_ok": True})
                return httpx.Response(400, json={"error": "not form encoded"})
            return httpx.Response(404)

        with self._patch_mock_transport(mock_handler):
            idx_path = gd.discover_site_spec(
                site_name="mocksite",
                base_url="https://mock.local",
                sample_readonly_outputs=False,
            )
            idx = json.loads(idx_path.read_text(encoding="utf-8"))
            qr = idx["quality_report"]

            # P1-3: HEAD and OPTIONS must be explicitly traced in skipped_operations_sample
            skipped_reasons = {(s["method"], s["path"]): s["reason"] for s in qr["skipped_operations_sample"]}
            self.assertEqual(skipped_reasons.get(("HEAD", "/items")), "unsupported_http_method_head")
            self.assertEqual(skipped_reasons.get(("OPTIONS", "/items")), "unsupported_http_method_options")

            # P1-4: Both OpenAPI docs adopted + hybrid JS route `/api/v4/projects` also discovered!
            self.assertEqual(len([s for s in qr["openapi_sources"] if s["adopted"]]), 2)
            self.assertEqual(qr["coverage"]["coverage_ratio"], "unknown")

            spec = sr.load_site_spec("mocksite")
            by_name = {t["name"]: t for t in spec["tools"]}
            self.assertIn("get_audit_logs", by_name)
            self.assertIn("get_projects", by_name)
            # P0-2: Ambiguous JS route `/api/v4/internal/do_magic` must be classified `unknown`, NOT `read_only`!
            self.assertEqual(by_name["get_internal_do_magic"]["safety"], "unknown")
            self.assertFalse(by_name["get_internal_do_magic"]["read_only"])

            # Reproduce exact 4 GETs by filling every property in `input_schema.properties` with "5"
            for tname in ("get_items", "get_users_by_uid", "get_items_by_id", "get_report"):
                t = by_name[tname]
                auto_args = {k: "5" for k in t["input_schema"]["properties"]}
                res = sr.execute_spec_tool("mocksite", tname, auto_args)
                self.assertTrue(res["ok"], f"{tname} failed: {res}")
                self.assertEqual(res["status"], "ok")

            # P1-6: Top-level array JSON, form-urlencoded, and unsupported multipart/form-data
            r_arr = sr.execute_spec_tool("mocksite", "post_bulk_tags", {"body": ["a", "b"]}, allow_writes=True)
            self.assertTrue(r_arr["ok"], r_arr)

            r_form = sr.execute_spec_tool("mocksite", "post_form_submit", {"title": "hello"}, allow_writes=True)
            self.assertTrue(r_form["ok"], r_form)

            calls_before = len(request_log)
            r_multi = sr.execute_spec_tool("mocksite", "post_upload_avatar", {"body": {}}, allow_writes=True)
            self.assertFalse(r_multi["ok"])
            self.assertEqual(r_multi["status"], "unsupported_operation")
            self.assertEqual(len(request_log), calls_before, "Unsupported media type must not send network request!")

    # ------------------------------------------------------------------
    # Checklist 2 & 3 + P0-1, P0-2, P0-3, P1-5, P2-2, P2-4:
    # Pre-flight blocks (0 network calls) + CLI/MCP parity + Search meta-tool boundary
    # ------------------------------------------------------------------
    def test_02_preflight_blocks_and_cli_mcp_parity(self) -> None:
        (self.session_dir / "sec_cookies.json").write_text(json.dumps({"sid": "secret_session"}), encoding="utf-8")
        openapi_doc = {
            "openapi": "3.0.3",
            "info": {"title": "SecTest", "version": "1.0"},
            "paths": {
                "/orders/{oid}": {
                    "get": {
                        "tags": ["orders"],
                        "parameters": [
                            {"name": "oid", "in": "path", "required": True, "schema": {"type": "string"}},
                            {"name": "limit", "in": "query", "required": False, "schema": {"type": "integer", "minimum": 1}},
                            {"name": "sid", "in": "cookie", "required": False, "schema": {"type": "string"}},
                        ],
                        "responses": {"200": {"description": "ok"}},
                    },
                    "delete": {
                        "tags": ["orders"],
                        "parameters": [{"name": "oid", "in": "path", "required": True, "schema": {"type": "string"}}],
                        "responses": {"200": {"description": "deleted"}},
                    },
                },
                "/biz_error": {
                    "get": {"tags": ["orders"], "responses": {"200": {"description": "200 with biz error"}}},
                },
                "/server_fail": {
                    "get": {"tags": ["orders"], "responses": {"500": {"description": "500"}}},
                },
            },
        }

        live_calls: List[str] = []

        def mock_handler(request: httpx.Request) -> httpx.Response:
            p = request.url.path
            if p == "/openapi.json":
                return httpx.Response(200, json=openapi_doc)
            if p == "/":
                return httpx.Response(200, text='<script src="/u.js"></script>')
            if p == "/u.js":
                return httpx.Response(200, text='var x = "/api/v4/orders/custom_endpoint";')
            if p in ("/api/openapi.json", "/swagger.json", "/api/docs", "/v3/api-docs", "/api/graphql", "/graphql", "/seeyon/ajaxStub.js"):
                return httpx.Response(404)
            live_calls.append(f"{request.method} {p}")
            if p == "/orders/10":
                return httpx.Response(200, json={"order_id": "10"})
            if p == "/biz_error":
                return httpx.Response(200, json={"success": False, "message": "Budget exhausted"})
            if p == "/server_fail":
                return httpx.Response(500, json={"error": "boom"})
            return httpx.Response(404)

        with self._patch_mock_transport(mock_handler):
            gd.discover_site_spec(site_name="sec", base_url="https://sec.local", sample_readonly_outputs=True)
            # P0-2: Confirm unknown JS endpoint `/api/v4/orders/custom_endpoint` was NEVER auto-sampled during discover!
            self.assertNotIn("GET /api/v4/orders/custom_endpoint", live_calls)
            live_calls.clear()

            # Build MCP handlers filtered ONLY to `get_orders` (`name_filter="get_orders"`)
            srv_name, list_fn, call_fn = sr.build_site_mcp_handlers("sec", domain="orders", name_filter="get_orders")
            listed_names = [t["name"] for t in list_fn()]
            self.assertEqual(listed_names, ["get_orders_by_oid"])

            runner = click.testing.CliRunner()
            cli_app = adapters.build_cli()

            def call_both(tool_name: str, args: Dict[str, Any]) -> tuple[Dict[str, Any], Dict[str, Any]]:
                mcp_msg = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": tool_name, "arguments": args}}
                mcp_resp = sr.handle_mcp_jsonrpc_message(
                    mcp_msg, server_name=srv_name, list_tools_fn=list_fn, call_tool_fn=call_fn
                )
                cli_res = runner.invoke(
                    cli_app,
                    ["site-run", "sec", tool_name, "--domain", "orders", "--filter", "get_orders", "--args-json", json.dumps(args)],
                )
                return json.loads(cli_res.output), mcp_resp["result"]

            # 1. Missing required param -> blocked pre-flight (0 network requests), CLI & MCP agree
            cli_out, mcp_out = call_both("get_orders_by_oid", {})
            self.assertEqual(cli_out["status"], "validation_error")
            self.assertTrue(mcp_out["isError"])
            self.assertEqual(mcp_out["structuredContent"]["status"], "validation_error")
            self.assertEqual(len(live_calls), 0)

            # 2. Type error (`limit: "bad"` or `limit: True`) -> blocked pre-flight (0 network requests)
            cli_out, mcp_out = call_both("get_orders_by_oid", {"oid": "10", "limit": True})
            self.assertEqual(cli_out["status"], "validation_error")
            self.assertTrue(mcp_out["isError"])
            self.assertEqual(len(live_calls), 0)

            # 3. Attempt to override active session cookie `sid` -> blocked pre-flight (0 network requests)
            cli_out, mcp_out = call_both("get_orders_by_oid", {"oid": "10", "sid": "evil"})
            self.assertEqual(cli_out["status"], "validation_error")
            self.assertTrue(mcp_out["isError"])
            self.assertEqual(len(live_calls), 0)

            # 4. P0-1: Tool in same domain (`get_biz_error`) but excluded by `name_filter="get_orders"` -> unauthorized!
            cli_out, mcp_out = call_both("get_biz_error", {})
            self.assertEqual(cli_out["status"], "unauthorized_tool")
            self.assertTrue(mcp_out["isError"])
            self.assertEqual(len(live_calls), 0)

            # 5. Valid call -> succeeds in both CLI & MCP (`isError=False`, 1 MCP call + 1 CLI call = 2 live calls)
            cli_out, mcp_out = call_both("get_orders_by_oid", {"oid": "10", "limit": 2})
            self.assertEqual(cli_out["status"], "ok")
            self.assertFalse(mcp_out["isError"])
            self.assertEqual(len(live_calls), 2)

            # 6. P0-2 & P0-3: Unfiltered domain checks for write block, unknown block, HTTP 500, and HTTP 200 business error
            _, list_all_fn, call_all_fn = sr.build_site_mcp_handlers("sec")
            for tname, expected_status in (
                ("delete_orders_by_oid", "blocked_write_operation"),
                ("get_orders_custom_endpoint", "blocked_unknown_safety"),
                ("get_server_fail", "http_error"),
                ("get_biz_error", "business_error"),
            ):
                resp = sr.handle_mcp_jsonrpc_message(
                    {"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"name": tname, "arguments": {"oid": "10"} if "oid" in tname else {}}},
                    server_name="sec",
                    list_tools_fn=list_all_fn,
                    call_tool_fn=call_all_fn,
                )
                self.assertTrue(resp["result"]["isError"], f"{tname} must report isError=True")
                self.assertEqual(resp["result"]["structuredContent"]["status"], expected_status)

            # 7. P2-2: Search meta-tool mode respects the exact same authorization filter
            _, meta_list_fn, meta_call_fn = sr.build_site_mcp_handlers("sec", domain="orders", name_filter="get_orders", mode="search")
            self.assertEqual([m["name"] for m in meta_list_fn()], ["search_tools", "describe_tool", "call_tool"])
            s_res = meta_call_fn("search_tools", {"query": "orders"})
            self.assertEqual([m["name"] for m in s_res["matches"]], ["get_orders_by_oid"])
            unauth_meta = meta_call_fn("call_tool", {"tool_name": "get_biz_error", "arguments": {}})
            self.assertEqual(unauth_meta["status"], "unauthorized_tool")

    # ------------------------------------------------------------------
    # Checklist 4 + P0-4:
    # Self-signed HTTPS rejected by default, succeeds with enterprise CA bundle
    # ------------------------------------------------------------------
    def test_03_tls_default_reject_and_enterprise_ca_bundle(self) -> None:
        cert_file = self.tmp_path / "ca.pem"
        key_file = self.tmp_path / "ca.key"
        _generate_self_signed_cert(cert_file, key_file)

        class _TLSHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                pass

            def do_GET(self) -> None:
                if self.path == "/openapi.json":
                    body = json.dumps(
                        {
                            "openapi": "3.0.3",
                            "info": {"title": "TLS", "version": "1.0"},
                            "paths": {"/ping": {"get": {"tags": ["sys"], "responses": {"200": {"description": "ok"}}}}},
                        }
                    ).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(body)
                elif self.path == "/ping":
                    body = json.dumps({"pong": True}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(body)
                else:
                    self.send_response(404)
                    self.end_headers()

        httpd = HTTPServer(("127.0.0.1", 0), _TLSHandler)
        port = httpd.server_address[1]
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(certfile=str(cert_file), keyfile=str(key_file))
        httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
        th = threading.Thread(target=httpd.serve_forever, daemon=True)
        th.start()

        try:
            url = f"https://127.0.0.1:{port}"
            # 1. Default (`verify_ssl=True`, no CA) MUST fail against untrusted self-signed cert
            with self.assertRaises(httpx.ConnectError):
                gd.discover_site_spec(site_name="tls_fail", base_url=url, sample_readonly_outputs=False)

            # 2. Providing enterprise `ca_bundle` MUST succeed with `verify_ssl=True`
            idx_p = gd.discover_site_spec(
                site_name="tls_ca",
                base_url=url,
                ca_bundle=str(cert_file),
                sample_readonly_outputs=True,
            )
            idx = json.loads(idx_p.read_text(encoding="utf-8"))
            self.assertTrue(idx["verify_ssl"])
            self.assertEqual(idx["ca_bundle"], str(cert_file))

            res = sr.execute_spec_tool("tls_ca", "get_ping", {})
            self.assertTrue(res["ok"], res)
            self.assertEqual(res["data"], {"pong": True})
        finally:
            httpd.shutdown()
            httpd.server_close()

    # ------------------------------------------------------------------
    # Checklist 5 + P2-3:
    # Regeneration removes deleted domains cleanly while preserving `_overrides.json`
    # ------------------------------------------------------------------
    def test_04_regeneration_removes_old_domain_and_preserves_overrides(self) -> None:
        state = {"version": 1}

        def mock_handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/openapi.json":
                paths: Dict[str, Any] = {
                    "/keep": {"get": {"tags": ["core"], "summary": "Auto summary", "responses": {"200": {"description": "ok"}}}}
                }
                if state["version"] == 1:
                    paths["/old"] = {"get": {"tags": ["legacy"], "responses": {"200": {"description": "old"}}}}
                return httpx.Response(200, json={"openapi": "3.0.3", "info": {"title": "Regen", "version": "1"}, "paths": paths})
            return httpx.Response(404)

        with self._patch_mock_transport(mock_handler):
            gd.discover_site_spec(site_name="regen", base_url="https://regen.local", sample_readonly_outputs=False)
            self.assertTrue((self.specs_dir / "regen" / "legacy.json").exists())

            # Save manual revision in `_overrides.json`
            (self.specs_dir / "regen" / "_overrides.json").write_text(
                json.dumps({"tools": {"get_keep": {"summary": "Human curated summary"}}}),
                encoding="utf-8",
            )

            # Regenerate with `legacy` domain removed
            state["version"] = 2
            gd.discover_site_spec(site_name="regen", base_url="https://regen.local", sample_readonly_outputs=False)

            self.assertFalse((self.specs_dir / "regen" / "legacy.json").exists())
            with self.assertRaises(FileNotFoundError):
                sr.load_site_spec("regen", domain="legacy")

            core_spec = sr.load_site_spec("regen", domain="core")
            self.assertEqual(core_spec["tools"][0]["summary"], "Human curated summary")
            self.assertTrue((self.specs_dir / "regen" / "_overrides.json").exists())

    # ------------------------------------------------------------------
    # Test 5: Multi-path same-name cookies + SSR HTML search form/table + jQuery AJAX/autocomplete
    # ------------------------------------------------------------------
    def test_05_multipage_ssr_table_and_multi_path_cookies(self) -> None:
        nav_html = """
        <html><head><title>Legacy ERP</title></head><body>
          <a href="/web/admin/ScProject/myprojectpmlist.html">我的项目</a>
          <a href="/web/frame/logout.html">退出</a>
          <script src="/scripts/app.js"></script>
        </body></html>
        """
        list_html = """
        <html><head><title>项目列表</title></head><body>
          <form id="searchForm" name="searchForm" action="/web/admin/ScProject/myprojectpmlist" method="post">
            <input name="projectName" type="text" placeholder="项目名称"/>
            <select name="projectStatus"><option value="">全部</option><option value="1">实施中</option></select>
            <input type="submit" value="查询"/>
          </form>
          <table>
            <tr><th>序号</th><th>项目</th><th>工作令号</th><th>状态</th></tr>
            <tr><td>1</td><td>智能巡检机器人</td><td>HX20250801</td><td>实施中</td></tr>
          </table>
        </body></html>
        """
        app_js = """
        $.ajax({
            url: contextpath + '/web/frame/getMailCount',
            type: 'post',
            dataType: 'json'
        });
        $('#projectName').autocomplete(contextpath + "/web/admin/ScProject/searchProject.html", {
            dataType: 'json',
            extraParams: { q: function(){}, module: function(){} }
        });
        """
        logout_hit = {"called": False}

        def mock_handler(request: httpx.Request) -> httpx.Response:
            p = request.url.path
            if "logout" in p:
                logout_hit["called"] = True
                return httpx.Response(200, text="logged out")
            if p == "/":
                return httpx.Response(
                    200,
                    text=nav_html,
                    headers=[
                        ("Set-Cookie", "JSESSIONID_EXT=root_val; Path=/"),
                        ("Set-Cookie", "JSESSIONID_EXT=sub_val; Path=/web/frame"),
                    ],
                )
            if p in ("/web/admin/ScProject/myprojectpmlist.html", "/web/admin/ScProject/myprojectpmlist"):
                return httpx.Response(200, text=list_html, headers={"Content-Type": "text/html;charset=UTF-8"})
            if p == "/scripts/app.js":
                return httpx.Response(200, text=app_js, headers={"Content-Type": "application/javascript"})
            if p == "/web/frame/getMailCount" and request.method == "POST":
                return httpx.Response(200, json={"resultFlag": 1, "count": 3})
            if p == "/web/admin/ScProject/searchProject.html" and request.method == "GET":
                return httpx.Response(200, json={"resultFlag": 1, "list": [{"name": "智能巡检机器人"}]})
            return httpx.Response(404)

        with self._patch_mock_transport(mock_handler):
            gd.discover_site_spec(site_name="legacy", base_url="http://legacy.local", follow_sso=False)
            self.assertFalse(logout_hit["called"], "Crawler must NEVER visit logout links!")

            spec = sr.load_site_spec("legacy")
            by_name = {t["name"]: t for t in spec["tools"]}
            self.assertIn("query_scproject_myprojectpmlist", by_name)
            self.assertIn("post_frame_getmailcount", by_name)
            self.assertIn("get_scproject_searchproject_html", by_name)

            # Execute SSR HTML table query -> returns structured JSON rows!
            r_tbl = sr.execute_spec_tool("legacy", "query_scproject_myprojectpmlist", {"projectStatus": "1"})
            self.assertTrue(r_tbl["ok"], r_tbl)
            self.assertEqual(r_tbl["data"]["row_count"], 1)
            self.assertEqual(r_tbl["data"]["rows"][0]["工作令号"], "HX20250801")

            # Execute autocomplete GET JSON lookup
            r_ac = sr.execute_spec_tool("legacy", "get_scproject_searchproject_html", {"q": "智能"})
            self.assertTrue(r_ac["ok"], r_ac)


if __name__ == "__main__":
    unittest.main(verbosity=2)
