"""Stage 2: System-Wide CAP4 Form Metadata Census (Read-Only, Zero GUI).

Automatically scans every authorized workflow template in the system (`newColl` -> `createOrEdit`)
and builds a complete taxonomy of:
- All control/input types (`inputType`, `isCustomField`)
- Required fields (`isNotNull == "1"`)
- Cross-table relation lookup fields (`relationInfo` / `relationShipId`)
- Dynamic linkage/calculation trigger fields (`isInCalculate == "1"`)
- Flat vs cascading multi-level enum dropdowns (`enums`)
- Detail subtables (`formson_*`)
"""
from __future__ import annotations

import json
import re
import time
import urllib.parse
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List

from .scanner import CATALOG_DIR, run_full_scan
from .session import OASessionManager


def _extract_subtable_columns_from_view(ce_data: Dict[str, Any], subtable_name: str) -> List[Dict[str, Any]]:
    """Extract subtable column definitions from CAP4 `tableInfo` or `viewInfo` without mutating state."""
    cols: List[Dict[str, Any]] = []
    # Check formson fieldInfo first
    for sv in (ce_data.get("tableInfo") or {}).get("formson") or []:
        if isinstance(sv, dict) and sv.get("tableName") == subtable_name:
            for fk, fi in (sv.get("fieldInfo") or {}).items():
                cols.append(
                    {
                        "field_key": fk,
                        "label": fi.get("display"),
                        "input_type": fi.get("inputType"),
                        "required": str(fi.get("isNotNull", "0")) == "1",
                        "in_calculate": str(fi.get("isInCalculate", "0")) == "1",
                        "has_relation": bool(fi.get("relationInfo")),
                    }
                )
    if cols:
        return cols
    # Fallback: scan viewInfo JSON for field definitions referencing this subtable
    view_str = json.dumps(ce_data.get("viewInfo") or {}, ensure_ascii=False)
    # Also check tableInfo.formson[i].dataSubLineInfos or hideValues
    for fk in sorted(set(re.findall(r'"(field\d{4})"', view_str))):
        pass
    return cols


def run_form_census(limit: int = 0) -> Dict[str, Any]:
    t0 = time.time()
    cat_path = CATALOG_DIR / "discovered_apis.json"
    if not cat_path.exists():
        run_full_scan()
    cat = json.loads(cat_path.read_text(encoding="utf-8"))
    templates = [m for m in cat["systems"]["oa"]["business_menus"] if m["kind"] == "workflow_template_create"]
    if limit > 0:
        templates = templates[:limit]

    oa = OASessionManager()
    input_type_counter: Counter = Counter()
    auth_counter: Counter = Counter()
    forms_report: List[Dict[str, Any]] = []
    errors: List[Dict[str, str]] = []

    total_fields = 0
    total_required = 0
    total_relation_fields = 0
    total_calc_triggers = 0
    total_enum_fields = 0
    total_cascading_enum_fields = 0
    total_custom_fields = 0
    total_subtables = 0

    with oa.get_client() as client:
        for tpl in templates:
            tid = tpl["params"].get("templateId")
            tname = tpl["name"]
            mpath = tpl["menu_path"]
            if not tid:
                continue
            try:
                r_nc = client.get(
                    f"/seeyon/collaboration/collaboration.do?method=newColl&from=templateNewColl&templateId={tid}&showTab=true"
                )
                if r_nc.status_code != 200:
                    errors.append({"template": tname, "reason": f"newColl HTTP {r_nc.status_code}"})
                    continue
                m_src = re.search(r"name='zwIframe'\s+src=\"([^\"]+)\"", r_nc.text)
                if not m_src:
                    errors.append({"template": tname, "reason": "non_cap4_or_no_iframe"})
                    continue
                q = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(m_src.group(1)).query))
                r_ce = client.post(
                    "/seeyon/rest/cap4/form/createOrEdit",
                    json={
                        "moduleId": q.get("moduleId"),
                        "moduleType": q.get("moduleType", "1"),
                        "rightId": q.get("rightId"),
                        "viewState": "1",
                        "operateType": "0",
                        "forceDb": True,
                    },
                )
                if r_ce.status_code != 200:
                    errors.append({"template": tname, "reason": f"createOrEdit HTTP {r_ce.status_code}"})
                    continue
                ce_data = (r_ce.json().get("data") or {}).get("data") or {}
                fmain = (ce_data.get("tableInfo") or {}).get("formmain") or {}
                field_info = fmain.get("fieldInfo") or {}

                fields_summary = []
                rel_fields = []
                calc_fields = []
                enum_fields = []
                custom_fields = []

                for fk, fi in field_info.items():
                    total_fields += 1
                    itype = str(fi.get("inputType") or "unknown")
                    auth = str(fi.get("auth") or "")
                    orig_auth = fi.get("originalAuth")
                    is_req = str(fi.get("isNotNull", "0")) == "1"
                    is_calc = str(fi.get("isInCalculate", "0")) == "1"
                    is_custom = str(fi.get("isCustomField", "0")) == "1"
                    rel_info = fi.get("relationInfo") or []
                    enums = fi.get("enums") or []
                    is_cascading = any(
                        isinstance(e, dict) and str(e.get("parentId", "0")) not in ("0", "", "None")
                        for e in enums
                    ) or any(
                        isinstance(e, dict) and int(e.get("level") or 0) > 0
                        for e in enums
                    )

                    input_type_counter[itype] += 1
                    auth_counter[auth] += 1
                    if is_req:
                        total_required += 1
                    if rel_info:
                        total_relation_fields += 1
                        rel_fields.append(
                            {
                                "field_key": fk,
                                "label": fi.get("display"),
                                "required": is_req,
                                "auth": auth,
                                "original_auth": orig_auth,
                                "relation_ship_ids": [str(r.get("relationShipId", "")) for r in rel_info if isinstance(r, dict)],
                            }
                        )
                    if is_calc:
                        total_calc_triggers += 1
                        calc_fields.append(
                            {
                                "field_key": fk,
                                "label": fi.get("display"),
                                "input_type": itype,
                                "has_enums": bool(enums),
                            }
                        )
                    if enums:
                        total_enum_fields += 1
                        if is_cascading:
                            total_cascading_enum_fields += 1
                        enum_fields.append(
                            {
                                "field_key": fk,
                                "label": fi.get("display"),
                                "input_type": itype,
                                "option_count": len(enums),
                                "is_cascading": is_cascading,
                                "in_calculate": is_calc,
                                "sample_options": [e.get("showValue") for e in enums[:6] if isinstance(e, dict)],
                            }
                        )
                    if is_custom:
                        total_custom_fields += 1
                        custom_fields.append({"field_key": fk, "label": fi.get("display"), "input_type": itype})

                    fields_summary.append(
                        {
                            "field_key": fk,
                            "label": fi.get("display"),
                            "input_type": itype,
                            "auth": auth,
                            "required": is_req,
                            "in_calculate": is_calc,
                            "has_relation": bool(rel_info),
                            "enum_count": len(enums),
                        }
                    )

                fsons = (ce_data.get("tableInfo") or {}).get("formson") or []
                subtables = []
                for sv in fsons:
                    if isinstance(sv, dict):
                        total_subtables += 1
                        subtables.append(
                            {
                                "table_name": sv.get("tableName"),
                                "display": sv.get("display"),
                                "can_add": str((sv.get("tableAuth") or {}).get("add", "0")) == "1",
                            }
                        )

                forms_report.append(
                    {
                        "template_name": tname,
                        "template_id": tid,
                        "menu_path": mpath,
                        "form_name": (ce_data.get("formInfo") or {}).get("formName"),
                        "master_table": fmain.get("tableName"),
                        "field_count": len(fields_summary),
                        "required_count": sum(1 for f in fields_summary if f["required"]),
                        "relation_fields": rel_fields,
                        "calc_trigger_fields": calc_fields,
                        "enum_fields": enum_fields,
                        "custom_fields": custom_fields,
                        "subtables": subtables,
                    }
                )
            except Exception as exc:
                errors.append({"template": tname, "reason": str(exc)[:160]})

    elapsed = round(time.time() - t0, 2)
    result = {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "elapsed_seconds": elapsed,
        "summary": {
            "templates_scanned": len(templates),
            "cap4_forms_parsed": len(forms_report),
            "failed_or_non_cap4": len(errors),
            "total_master_fields": total_fields,
            "total_required_fields": total_required,
            "forms_with_relation_lookup": sum(1 for f in forms_report if f["relation_fields"]),
            "total_relation_fields": total_relation_fields,
            "forms_with_calc_triggers": sum(1 for f in forms_report if f["calc_trigger_fields"]),
            "total_calc_trigger_fields": total_calc_triggers,
            "forms_with_enums": sum(1 for f in forms_report if f["enum_fields"]),
            "total_enum_fields": total_enum_fields,
            "total_cascading_enum_fields": total_cascading_enum_fields,
            "total_custom_plugin_fields": total_custom_fields,
            "forms_with_subtables": sum(1 for f in forms_report if f["subtables"]),
            "total_subtables": total_subtables,
            "input_type_distribution": dict(input_type_counter.most_common()),
            "auth_distribution": dict(auth_counter.most_common()),
        },
        "errors": errors,
        "forms": forms_report,
    }
    CATALOG_DIR.mkdir(parents=True, exist_ok=True)
    out_path = CATALOG_DIR / "form_census.json"
    out_path.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    return result
