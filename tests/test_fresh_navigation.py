"""End-to-end CLI and MCP tests with synthetic pages and isolated empty roots."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import httpx
from click.testing import CliRunner
from system2tool import adapters, generic_discover as gd, spec_runtime as sr


LABELS = {"测试管理": ["我提交的BUG", "BUG分配", "申请测试", "测试反馈", "申请部署", "部署反馈"],
          "工作日志": ["项目日志"], "财富库": ["项目库"]}


def run_demo(missing=None):
    pages = {}
    nav = "<nav><ul>"
    for group, names in LABELS.items():
        nav += f"<li>{group}<ul>"
        for name in names:
            path = f"/web/admin/Demo/list{len(pages)}.html"
            pages[path] = name
            nav += f'<li><a href="{path}">{name}</a></li>'
        nav += "</ul></li>"
    nav += "</ul></nav>"

    def respond(req):
        assert req.url.host == "demo.invalid"
        path = req.url.path
        if path == "/":
            html = nav
        elif path in pages and pages[path] != missing:
            html = f"""<form id="searchForm" action="{path[:-5]}" method="post">
              <input type="text" name="term"/><input type="submit" value="查询"/></form>
              <table><tr><th>序号</th><th>名称</th><th>状态</th></tr>
              <tr><td>1</td><td>Demo</td><td>OK</td></tr></table>"""
        else:
            return httpx.Response(404)
        return httpx.Response(200, html="<html><body>" + html + "</body></html>")

    orig = httpx.Client
    def client(*args, **kw):
        return orig(*args, **kw, transport=httpx.MockTransport(respond))

    with tempfile.TemporaryDirectory() as root:
        dirs = dict(SPECS_DIR=Path(root)/"specs", SESSION_DIR=Path(root)/"sessions")
        assert not list(Path(root).iterdir())
        with patch.multiple(gd, **dirs), patch.multiple(sr, **dirs), patch.object(httpx, "Client", client):
            cli = adapters.build_cli()
            def run(*args):
                result = CliRunner().invoke(cli, args)
                if result.exit_code:
                    raise AssertionError(result.output) from result.exception
                return json.loads(result.output)
            run("discover", "--site", "demo", "--url", "https://demo.invalid", "--no-follow-sso")
            report = sr.load_site_index("demo")["quality_report"]["navigation"]
            _, _, call = sr.build_site_mcp_handlers("demo", mode="search")
            rows = []
            for path, label in pages.items():
                expected = [t["name"] for t in sr.load_site_spec("demo")["tools"]
                            if t["source"] == "ssr_html:" + path]
                cli_hits = run("site-tools", "demo", "--search", label)["tools"]
                mcp_hits = call("search_tools", {"query": label})["matches"]
                rows.append(dict(label=label, expected=expected, cli=[t["name"] for t in cli_hits],
                                 mcp=[t["name"] for t in mcp_hits]))
            return dict(synthetic=True, empty_start=True, omitted=missing, navigation=report, results=rows)


class FreshNavigation(unittest.TestCase):
    def test_other_vocabulary(self):
        with patch.dict(LABELS, {"仓储": ["库存盘点", "到货登记"]}, clear=True):
            data = run_demo()
            for row in data["results"]:
                self.assertEqual(len(row["expected"]), 1)
                self.assertEqual(row["cli"], row["expected"])
                self.assertEqual(row["mcp"], row["expected"])

    def test_new_and_missing(self):
        for missing in (None, "项目库"):
            with self.subTest(missing=missing):
                data = run_demo(missing)
                self.assertEqual(data["navigation"]["unresolved"], int(bool(missing)))
                for row in data["results"]:
                    self.assertEqual(len(row["expected"]), int(row["label"] != missing))
                    self.assertEqual(row["cli"], row["expected"])
                    self.assertEqual(row["mcp"], row["expected"])
