"""Stage 3: Stateless Dynamic Form Linkage State-Machine Prober (Zero Side Effects, Zero GUI).

Automatically discovers dynamic form transition rules:
  (trigger_field = option_value) -> {auth_changes, required_changes, cascading_enums, calculated_values}
by invoking CAP4's stateless `/seeyon/rest/cap4/form/calculate` endpoint across enum/trigger branches
and diffing `tableData` deltas against the baseline schema.
"""
from __future__ import annotations

import json
import re
import urllib.parse
from typing import Any, Dict, List

from .scanner import CATALOG_DIR, run_full_scan
from .session import OASessionManager


def probe_form_linkage(template_name: str, max_options_per_field: int = 5) -> Dict[str, Any]:
    cat_path = CATALOG_DIR / "discovered_apis.json"
    if not cat_path.exists():
        run_full_scan()
    cat = json.loads(cat_path.read_text(encoding="utf-8"))
    templates = [m for m in cat["systems"]["oa"]["business_menus"] if m["kind"] == "workflow_template_create"]
    target = next((t for t in templates if t["name"] == template_name or template_name in t["menu_path"]), None)
    if not target:
        return {"status": "error", "error": f"未找到名为 '{template_name}' 的流程表单模板"}

    tid = target["params"].get("templateId")
    oa = OASessionManager()
    with oa.get_client() as client:
        r_nc = client.get(
            f"/seeyon/collaboration/collaboration.do?method=newColl&from=templateNewColl&templateId={tid}&showTab=true"
        )
        r_nc.raise_for_status()
        m_src = re.search(r"name='zwIframe'\s+src=\"([^\"]+)\"", r_nc.text)
        if not m_src:
            return {"status": "error", "error": "该模板不是 CAP4 表单"}
        q = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(m_src.group(1)).query))
        ce = client.post(
            "/seeyon/rest/cap4/form/createOrEdit",
            json={
                "moduleId": q.get("moduleId"),
                "moduleType": q.get("moduleType", "1"),
                "rightId": q.get("rightId"),
                "viewState": "1",
                "operateType": "0",
                "forceDb": True,
            },
        ).json()["data"]["data"]

        fmain = ce["tableInfo"]["formmain"]
        tname = fmain["tableName"]
        finfo = fmain["fieldInfo"]
        content = ce["content"]
        base_values = {fk: ("" if fi.get("value") is None else str(fi.get("value"))) for fk, fi in finfo.items()}
        key_to_label = {fk: (fi.get("display") or fk) for fk, fi in finfo.items()}

        # Identify candidate trigger fields: fields with enums (especially those with isInCalculate == "1")
        triggers = [
            (fk, fi)
            for fk, fi in finfo.items()
            if (fi.get("enums") or []) and (str(fi.get("isInCalculate", "0")) == "1" or fi.get("auth") == "edit")
        ]
        # Prioritize isInCalculate == "1" first
        triggers.sort(key=lambda pair: (0 if str(pair[1].get("isInCalculate", "0")) == "1" else 1, pair[0]))

        transitions: List[Dict[str, Any]] = []
        probed_calls = 0

        for fk, fi in triggers:
            enums = [e for e in (fi.get("enums") or []) if isinstance(e, dict) and e.get("id")]
            for opt in enums[:max_options_per_field]:
                opt_id = str(opt["id"])
                opt_label = opt.get("showValue") or opt_id
                main_data = dict(base_values)
                main_data[fk] = opt_id
                payload = {
                    "formId": str(content["contentTemplateId"]),
                    "formMasterDataId": str(content["contentDataId"]),
                    "rightId": f"{content['viewId']}.{content['rightId']}",
                    "moduleId": str(content["moduleId"]),
                    "moduleType": "1",
                    "viewState": "1",
                    "triggerField": f"{tname}.{fk}",
                    "content": content,
                    "attachments": [],
                    tname: main_data,
                }
                probed_calls += 1
                rc = client.post("/seeyon/rest/cap4/form/calculate", json=payload)
                if rc.status_code != 200:
                    continue
                cdata = (rc.json().get("data") or {}).get("data") or {}
                table_data = cdata.get("tableData") or {}

                deltas: List[Dict[str, Any]] = []
                # Inspect master table deltas
                m_delta = table_data.get(tname) or {}
                if isinstance(m_delta, dict):
                    for dfk, dval in m_delta.items():
                        if not isinstance(dval, dict) or dfk == fk:
                            continue
                        change: Dict[str, Any] = {
                            "table": tname,
                            "field_key": dfk,
                            "label": key_to_label.get(dfk, dfk),
                        }
                        has_meaningful = False
                        if dval.get("auth") is not None and dval.get("auth") != finfo.get(dfk, {}).get("auth"):
                            change["auth_changed_to"] = dval["auth"]
                            has_meaningful = True
                        if dval.get("isNotNull") is not None and str(dval.get("isNotNull")) != str(finfo.get(dfk, {}).get("isNotNull", "0")):
                            change["required_changed_to"] = str(dval["isNotNull"]) == "1"
                            has_meaningful = True
                        if dval.get("enums"):
                            change["cascading_enums"] = [
                                e.get("showValue") for e in dval["enums"][:8] if isinstance(e, dict)
                            ]
                            has_meaningful = True
                        if dval.get("value") not in (None, "", base_values.get(dfk)):
                            change["calculated_value"] = dval.get("showValue") or dval.get("value")
                            has_meaningful = True
                        if has_meaningful:
                            deltas.append(change)

                # Inspect subtable deltas
                for st_name, st_val in table_data.items():
                    if st_name == tname or not isinstance(st_val, dict):
                        continue
                    upd = st_val.get("update") or {}
                    if upd:
                        affected_sub_fields = sorted({sfk for row in upd.values() if isinstance(row, dict) for sfk in row.keys()})
                        if affected_sub_fields:
                            deltas.append(
                                {
                                    "table": st_name,
                                    "subtable_fields_recalculated": affected_sub_fields,
                                }
                            )

                if deltas:
                    transitions.append(
                        {
                            "trigger_field": f"{key_to_label.get(fk, fk)} ({fk})",
                            "selected_option": opt_label,
                            "option_id": opt_id,
                            "effects": deltas,
                        }
                    )

    result = {
        "status": "ok",
        "template_name": target["name"],
        "master_table": tname,
        "trigger_fields_checked": len(triggers),
        "stateless_calculate_calls": probed_calls,
        "discovered_transitions_count": len(transitions),
        "transitions": transitions,
    }
    return result
