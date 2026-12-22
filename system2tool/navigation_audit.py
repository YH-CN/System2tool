"""Compare local menu HTML snapshots with tool provenance. No network or script execution."""
import json
from collections import defaultdict
from html.parser import HTMLParser
from pathlib import Path

import click

import re
import unicodedata


class Menu(HTMLParser):
    """Read an exported navigation fragment, retaining nested list items and loose links."""

    def __init__(self):
        super().__init__()
        self.root = {"children": []}
        self.stack = [("", self.root)]
        self.skip = None

    def handle_starttag(self, tag, attrs):
        if self.skip:
            return
        if tag in ("script", "style", "template"):
            self.skip = tag
            return
        attr = dict(attrs)
        parent_tag, parent = self.stack[-1]
        if tag in ("a", "button") and parent_tag == "li" and not parent.get("control"):
            node = parent
        elif tag == "li" or tag in ("a", "button") or attr.get("role") in ("menuitem", "treeitem"):
            node = {"text": [], "children": []}
            parent["children"].append(node)
        else:
            return
        if tag in ("a", "button"):
            node["control"] = True
        if attr.get("aria-label"):
            node["label"] = attr["aria-label"]
        if (attr.get("href") or "").startswith("/") and not attr["href"].startswith("//"):
            node["page"] = attr["href"].split("#")[0]
        self.stack.append((tag, node))

    def handle_data(self, data):
        if not self.skip and len(self.stack) > 1:
            self.stack[-1][1]["text"].append(data)

    def handle_endtag(self, tag):
        if self.skip:
            if tag == self.skip:
                self.skip = None
        elif self.stack[-1][0] == tag:
            self.stack.pop()


def audit(fragments, site_dir):
    from .coverage import read_snapshot
    index, tools = read_snapshot(site_dir)
    return compare(fragments, index["site"], tools, offline=True)


def compare(fragments, site, tools, offline=False):
    by_page = defaultdict(set)
    for name, tool in tools.items():
        source = tool.get("source") or ""
        if source.startswith(("ssr_html:/", "html_form:/")):
            by_page[source.partition(":")[2]].add(name)
    rows = {}

    def visit(nodes, prefix):
        for node in nodes:
            label = node.get("label") or " ".join("".join(node["text"]).split()) or "[未命名]"
            path = prefix + (label,)
            row = rows.setdefault(path, {"path": list(path), "children_seen": False, "candidates": set()})
            row["children_seen"] |= bool(node["children"])
            row["candidates"].update(by_page.get(node.get("page"), ()))
            visit(node["children"], path)

    for html in fragments:
        menu = Menu()
        menu.feed(html)
        menu.close()
        visit(menu.root["children"], ())
    if not rows:
        raise ValueError("No menu entries recognized in the supplied HTML")
    for row in rows.values():
        row["candidates"] = sorted(row["candidates"])
        row["status"] = ("page_candidate" if row["candidates"] else
                         "branch_observed" if row["children_seen"] else "unresolved")
    return dict(site=site, offline=offline, tools_checked=len(tools),
                tools_with_source_page=sum(map(len, by_page.values())),
                entries=list(rows.values()), unresolved=sum(r["status"] == "unresolved" for r in rows.values()))


def annotate_navigation(html, site, tools):
    """Label existing records from already available navigation markup only."""
    fragments = re.findall(r"<nav\b[^>]*>(.*?)</nav\s*>", html, re.I | re.S)
    if not fragments:
        return {"status": "not_observed", "entries": []}
    by_name = {t["name"]: t for t in tools}
    try:
        report = compare(fragments, site, by_name)
    except ValueError:
        return {"status": "not_observed", "entries": []}
    for row in report["entries"]:
        for name in row["candidates"]:
            by_name[name].setdefault("menu_paths", []).append(row["path"])
    report["status"] = "partial" if report["unresolved"] else "observed"
    return report


def menu_matches(tool, query):
    def norm(text):
        return re.sub(r"[\s/→>]+", "", unicodedata.normalize("NFKC", text).casefold())
    key = norm(query)
    return bool(key) and any(key in norm(" ".join(path)) for path in tool.get("menu_paths", []))


@click.command("audit-navigation", help="离线比对多个菜单 HTML 片段与规格中的来源页。")
@click.argument("menus", nargs=-1, required=True, type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option("--site-dir", required=True, type=click.Path(exists=True, file_okay=False, path_type=Path))
@click.option("--output", type=click.Path(dir_okay=False, path_type=Path))
def audit_navigation(menus, site_dir, output):
    try:
        report = audit((p.read_text(encoding="utf-8-sig") for p in menus), site_dir)
        content = json.dumps(report, ensure_ascii=False, indent=2)
        if output:
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_text(content + "\n", encoding="utf-8")
        click.echo(content)
    except (ValueError, OSError, KeyError, TypeError) as exc:
        raise click.ClickException(str(exc)) from exc
