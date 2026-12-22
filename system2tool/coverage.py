"""Offline comparison of a reviewed business checklist with indexed specs."""
import json
from collections import Counter
from pathlib import Path
from typing import Literal

import click
from pydantic import BaseModel, Field

from .spec_runtime import SPECS_DIR


class Action(BaseModel):
    id: str = Field(min_length=1)
    label: str = Field(min_length=1)
    effect: Literal["read_only", "write"]
    tools: list[str]


class Checklist(BaseModel):
    site: str
    scope: str
    source: str
    actions: list[Action] = Field(min_length=1)


def assess(action, tools):
    matches = []
    for name in action.tools:
        if name not in tools:
            continue
        tool = tools[name]
        safety = tool.get("safety", "unknown")
        if safety not in (action.effect, "unknown"):
            continue
        verification = tool.get("verification_status", "not_tested")
        if tool.get("execution_support", "supported") != "supported" or verification == "verified_failed":
            status = "blocked"
        elif (safety == action.effect and verification == "verified_ok"
              and tool.get("tier") == "verified"
              and action.id in tool.get("verified_actions", [])):
            status = "verified"
        else:
            status = "candidate"
        matches.append(dict(tool=name, safety=safety, verification=verification, status=status))
    states = {m["status"] for m in matches}
    status = next((s for s in ("verified", "candidate", "blocked") if s in states), "missing")
    return dict(id=action.id, label=action.label, effect=action.effect, status=status, matches=matches)


def read_snapshot(site_dir):
    def read(name):
        path = (site_dir / name).resolve()
        if path.parent != site_dir.resolve() or path.suffix != ".json":
            raise ValueError("Invalid domain file")
        return json.loads(path.read_text(encoding="utf-8-sig"))

    index = read("_index.json")
    tools = {}
    for domain in index["domains"]:
        for tool in read(domain["file"])["tools"]:
            if tool["name"] in tools:
                raise ValueError("Duplicate tool name: " + tool["name"])
            tools[tool["name"]] = tool
    return index, tools


def build_report(checklist, site_dir):
    index, tools = read_snapshot(site_dir)
    if index["site"] != checklist.site:
        raise ValueError("Checklist and site do not match")
    if len({a.id for a in checklist.actions}) != len(checklist.actions):
        raise ValueError("Duplicate action ID")
    actions = [assess(a, tools) for a in checklist.actions]
    counts = Counter(a["status"] for a in actions)
    return dict(site=checklist.site, scope=checklist.scope, source=checklist.source,
                snapshot=index.get("discovered_at"), offline=True, tools_checked=len(tools),
                actions=actions, counts={s: counts[s] for s in ("verified", "candidate", "blocked", "missing")})


@click.command("check-coverage", help="离线核对业务清单与已生成工具，不调用站点。")
@click.argument("checklist", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option("--site-dir", type=click.Path(exists=True, file_okay=False, path_type=Path))
@click.option("--output", type=click.Path(dir_okay=False, path_type=Path))
@click.option("--strict", is_flag=True, help="存在未验证业务动作时以状态码 1 退出。")
def check_coverage(checklist, site_dir, output, strict):
    try:
        spec = Checklist.model_validate_json(checklist.read_text(encoding="utf-8-sig"))
        report = build_report(spec, site_dir or SPECS_DIR / spec.site)
        content = json.dumps(report, ensure_ascii=False, indent=2)
        if output:
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_text(content + "\n", encoding="utf-8")
        click.echo(content)
    except (ValueError, OSError, KeyError, TypeError) as exc:
        raise click.ClickException(str(exc)) from exc
    if strict and report["counts"]["verified"] != len(report["actions"]):
        raise click.exceptions.Exit(1)
