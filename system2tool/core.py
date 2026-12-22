"""Agent-agnostic Capability & Workflow Core.

Defines a single unified registry (`REGISTRY`) containing:
1. Atomic API capabilities (`kind="atomic"`) discovered from undocumented systems (OA & GitLab)
2. Independent composed workflows (`kind="workflow"`) that pull redundant pagination, ID lookup,
   date-boundary filtering, and business-rule aggregation out of agent prompts.

Every capability registered here is automatically exposed as BOTH a typed CLI command AND an MCP tool.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from typing import Any, Callable, Dict, List, Literal, Optional, Type

from pydantic import BaseModel, Field

from .scanner import CATALOG_DIR, classify_readonly, run_full_scan
from .session import GitLabSessionManager, OASessionManager


@dataclass(frozen=True)
class CapabilitySpec:
    name: str
    kind: Literal["atomic", "workflow"]
    system: Literal["oa", "gitlab", "cross_system"]
    summary: str
    input_model: Type[BaseModel]
    handler: Callable[[BaseModel], Dict[str, Any]]
    read_only: bool = True


REGISTRY: Dict[str, CapabilitySpec] = {}


def register_capability(
    *,
    name: str,
    kind: Literal["atomic", "workflow"],
    system: Literal["oa", "gitlab", "cross_system"],
    summary: str,
    input_model: Type[BaseModel],
) -> Callable[[Callable[[Any], Dict[str, Any]]], Callable[[Any], Dict[str, Any]]]:
    def decorator(fn: Callable[[Any], Dict[str, Any]]) -> Callable[[Any], Dict[str, Any]]:
        REGISTRY[name] = CapabilitySpec(
            name=name,
            kind=kind,
            system=system,
            summary=summary,
            input_model=input_model,
            handler=fn,
            read_only=True,
        )
        return fn

    return decorator


def _load_catalog() -> Dict[str, Any]:
    path = CATALOG_DIR / "discovered_apis.json"
    if not path.exists():
        run_full_scan()
    return json.loads(path.read_text(encoding="utf-8"))


def _mask_sensitive_value(col_name: str, val: Any) -> Any:
    """Mask bank card / ID numbers in read-only outputs per enterprise data hygiene."""
    if not isinstance(val, str) or len(val) < 8:
        return val
    if any(k in col_name for k in ("账号", "卡号", "身份证", "银行账户")) and re.fullmatch(r"\d{10,25}", val):
        return f"{val[:4]}****{val[-4:]}"
    return val


# ============================================================================
# 1. ATOMIC CAPABILITIES (自由组合的原子接口层)
# ============================================================================

class OAMenusInput(BaseModel):
    keyword: str = Field(default="", description="按菜单名称或路径模糊筛选（如：采购、合同、专利、报销、档案）")
    kind: Literal["all", "cap4_unflow_archive", "report4_query", "collaboration_list", "workflow_template_create", "page"] = Field(
        default="all", description="按菜单承载类型过滤"
    )


@register_capability(
    name="oa_menus_list",
    kind="atomic",
    system="oa",
    summary="查询当前账号授权可见的 OA 业务菜单、CAP4 业务档案台账、Report4 报表与流程模板清单",
    input_model=OAMenusInput,
)
def oa_menus_list(args: OAMenusInput) -> Dict[str, Any]:
    cat = _load_catalog()
    menus = cat["systems"]["oa"]["business_menus"]
    matched = []
    for m in menus:
        if args.kind != "all" and m["kind"] != args.kind:
            continue
        if args.keyword and args.keyword.lower() not in m["menu_path"].lower():
            continue
        matched.append(
            {
                "menu_path": m["menu_path"],
                "name": m["name"],
                "kind": m["kind"],
                "read_only_entry": m["read_only_entry"],
                "params": m["params"],
            }
        )
    return {
        "status": "ok" if matched else "empty",
        "count": len(matched),
        "items": matched,
    }


class OACollabListInput(BaseModel):
    box: Literal["pending", "done", "sent", "waitsend"] = Field(
        default="sent", description="事项盒子：pending(待办)/done(已办)/sent(已发)/waitsend(待发)"
    )
    page: int = Field(default=1, ge=1, description="页码（从 1 开始）")
    page_size: int = Field(default=20, ge=1, le=100, description="每页条数")
    keyword: str = Field(default="", description="按标题关键字本地精确子串过滤（可选）")


_BOX_METHOD_MAP = {
    "pending": "getPendingList",
    "done": "getDoneList",
    "sent": "getSentList",
    "waitsend": "getWaitSendList",
}


@register_capability(
    name="oa_collab_list",
    kind="atomic",
    system="oa",
    summary="查询致远 OA 协同事项单页列表（待办/已办/已发/待发），返回标准单据标识、标题、发起时间与流程状态",
    input_model=OACollabListInput,
)
def oa_collab_list(args: OACollabListInput) -> Dict[str, Any]:
    method = _BOX_METHOD_MAP[args.box]
    oa = OASessionManager()
    with oa.get_client() as client:
        resp = client.post(
            "/seeyon/ajax.do?method=ajaxAction&managerName=colManager",
            data={
                "managerMethod": method,
                "arguments": json.dumps([{"page": args.page, "size": args.page_size}, {}]),
            },
            headers={"X-Requested-With": "XMLHttpRequest"},
        )
        resp.raise_for_status()
        payload = resp.json()

    rows = payload.get("data") or []
    normalized = []
    for r in rows:
        subj = r.get("subject") or ""
        if args.keyword and args.keyword.lower() not in subj.lower():
            continue
        normalized.append(
            {
                "affair_id": str(r.get("affairId", "")),
                "summary_id": str(r.get("summaryId", "")),
                "subject": subj,
                "starter": r.get("startMemberName"),
                "create_date": r.get("createDate"),
                "finish_date": r.get("finishDate"),
                "state_code": r.get("state"),
                "summary_state": r.get("summaryState"),
                "flow_finished": bool(r.get("flowFinished")),
                "template_id": str(r.get("templeteId") or ""),
                "form_app_id": str(r.get("formAppId") or ""),
                "form_record_id": str(r.get("formRecordid") or ""),
            }
        )
    return {
        "status": "ok" if normalized else "empty",
        "box": args.box,
        "page": payload.get("page", args.page),
        "pages": payload.get("pages", 1),
        "total_in_box": payload.get("total", len(rows)),
        "returned_count": len(normalized),
        "items": normalized,
    }


class OACollabDetailInput(BaseModel):
    summary_id: str = Field(..., description="协同单据 summary_id（可从 oa_collab_list 获取）")


@register_capability(
    name="oa_collab_detail",
    kind="atomic",
    system="oa",
    summary="按 summary_id 查询 OA 协同审批单详情元数据（当前节点、状态、回复数、创建时间等）",
    input_model=OACollabDetailInput,
)
def oa_collab_detail(args: OACollabDetailInput) -> Dict[str, Any]:
    oa = OASessionManager()
    with oa.get_client() as client:
        resp = client.post(
            "/seeyon/ajax.do?method=ajaxAction&managerName=colManager",
            data={"managerMethod": "getSummaryById", "arguments": json.dumps([args.summary_id])},
            headers={"X-Requested-With": "XMLHttpRequest"},
        )
        resp.raise_for_status()
        if not resp.text or resp.text.strip() == "null":
            return {"status": "empty", "summary_id": args.summary_id, "detail": None}
        d = resp.json()
    return {
        "status": "ok",
        "summary_id": str(d.get("id", args.summary_id)),
        "detail": {
            "subject": d.get("subject"),
            "state": d.get("state"),
            "sub_state": d.get("subState"),
            "create_date": d.get("createDate"),
            "finish_date": d.get("finishDate"),
            "current_nodes_info": d.get("currentNodesInfo"),
            "reply_counts": d.get("replyCounts"),
            "form_app_id": str(d.get("formAppid") or ""),
            "form_record_id": str(d.get("formRecordid") or ""),
            "process_id": str(d.get("processId") or ""),
        },
    }


class OACap4ArchiveInput(BaseModel):
    archive_name: str = Field(
        ...,
        description="CAP4 业务档案名称（如：项目档案、专利档案、软著档案、论文档案、核心算法模型档案、标准技术文件档案、银行账户档案、本人借款档案）",
    )
    page: int = Field(default=1, ge=1, description="页码")
    page_size: int = Field(default=20, ge=1, le=100, description="每页条数")


@register_capability(
    name="oa_cap4_archive_query",
    kind="atomic",
    system="oa",
    summary="查询任意 CAP4 无流程业务档案台账，自动完成内部字段名（如 field0001）到中文业务列名的映射及敏感号段脱敏",
    input_model=OACap4ArchiveInput,
)
def oa_cap4_archive_query(args: OACap4ArchiveInput) -> Dict[str, Any]:
    cat = _load_catalog()
    archives = [m for m in cat["systems"]["oa"]["business_menus"] if m["kind"] == "cap4_unflow_archive"]
    target = next((a for a in archives if a["name"] == args.archive_name or args.archive_name in a["menu_path"]), None)
    if not target:
        return {
            "status": "error",
            "error": f"未找到名为 '{args.archive_name}' 的 CAP4 档案",
            "available_archives": sorted({a["name"] for a in archives}),
        }
    p = target["params"]
    oa = OASessionManager()
    with oa.get_client() as client:
        resp = client.post(
            "/seeyon/rest/cap4/form/getCAPFormUnFlowList",
            json={
                "bussId": p.get("businessId"),
                "formTemplateId": p.get("moduleId"),
                "formId": p.get("formId"),
                "page": args.page,
                "pageSize": args.page_size,
            },
        )
        resp.raise_for_status()
        envelope = resp.json()

    inner = (envelope.get("data") or {}).get("data")
    if not isinstance(inner, dict):
        return {"status": "error", "archive_name": target["name"], "raw_message": (envelope.get("data") or {}).get("message")}

    field_map = {
        (f.get("fieldName") or f.get("name")): f.get("display", f.get("fieldName"))
        for f in (inner.get("fields") or [])
        if (f.get("fieldName") or f.get("name"))
    }
    rows_out = []
    for raw_row in inner.get("datas") or []:
        item: Dict[str, Any] = {"id": str(raw_row.get("id", ""))}
        for fk, col_label in field_map.items():
            cell = raw_row.get(fk)
            val = cell.get("value") if isinstance(cell, dict) else cell
            item[col_label] = _mask_sensitive_value(col_label, val)
        rows_out.append(item)

    total = int(inner.get("total") or 0)
    return {
        "status": "ok" if rows_out else "empty",
        "archive_name": target["name"],
        "menu_path": target["menu_path"],
        "columns": list(field_map.values()),
        "page": int(inner.get("page") or args.page),
        "pages": int(inner.get("pages") or 1),
        "total": total,
        "rows": rows_out,
    }


class OAReport4QueryInput(BaseModel):
    report_name: str = Field(..., description="Report4 查询报表名称（如：专利档案查询、软著档案查询）")
    page: int = Field(default=1, ge=1, description="页码")
    page_size: int = Field(default=20, ge=1, le=100, description="每页条数")
    keyword: str = Field(default="", description="按任意列文本模糊过滤（可选）")


@register_capability(
    name="oa_report4_query",
    kind="atomic",
    system="oa",
    summary="查询 OA Report4 业务查询报表（如专利档案查询、软著档案查询），自动映射动态表头并返回结构化记录",
    input_model=OAReport4QueryInput,
)
def oa_report4_query(args: OAReport4QueryInput) -> Dict[str, Any]:
    cat = _load_catalog()
    reports = [m for m in cat["systems"]["oa"]["business_menus"] if m["kind"] == "report4_query"]
    target = next((r for r in reports if r["name"] == args.report_name or args.report_name in r["menu_path"]), None)
    if not target:
        return {
            "status": "error",
            "error": f"未找到名为 '{args.report_name}' 的查询报表",
            "available_reports": [r["name"] for r in reports],
        }
    b_id = target["params"]["businessId"]
    d_id = target["params"]["designId"]
    oa = OASessionManager()
    with oa.get_client() as client:
        resp = client.post(
            f"/seeyon/rest/cap4/report/{b_id}/query/{d_id}/1",
            json={
                "id": d_id,
                "platform": "1",
                "op": "default",
                "queryParams": {"userConditions": [], "customOrderFields": []},
                "pagination": {"page": args.page, "pageSize": args.page_size},
                "enableConStyle": True,
            },
        )
        resp.raise_for_status()
        envelope = resp.json()
        inner = (envelope.get("data") or {}).get("data")
        if not isinstance(inner, dict):
            return {"status": "error", "report_name": target["name"], "raw_message": (envelope.get("data") or {}).get("message")}

    fields = [f.get("name", f"col_{idx}") for idx, f in enumerate(inner.get("fields") or [])]
    rows_out = []
    for raw_item in inner.get("data") or []:
        cells = raw_item.get("data") or {}
        record: Dict[str, Any] = {}
        if raw_item.get("identifier"):
            record["_row_id"] = str(raw_item["identifier"])
        for idx, col_name in enumerate(fields):
            cell = cells.get(str(idx)) or {}
            record[col_name] = cell.get("v")
        if args.keyword:
            joined = " ".join(str(v or "") for k, v in record.items() if k != "_row_id").lower()
            if args.keyword.lower() not in joined:
                continue
        rows_out.append(record)

    return {
        "status": "ok" if rows_out else "empty",
        "report_name": target["name"],
        "title": inner.get("title"),
        "columns": fields,
        "page": int(inner.get("page") or args.page),
        "pages": int(inner.get("pages") or 1),
        "total": int(inner.get("total") or len(rows_out)),
        "returned_count": len(rows_out),
        "rows": rows_out,
    }


class OARpcReadonlyInput(BaseModel):
    manager_name: str = Field(..., description="discovered_apis.json 中的 RPC manager 名称（如 portalManager, bulDataManager）")
    method_name: str = Field(..., description="只读 RPC 方法名（必须通过只读安全分类校验）")
    arguments: List[Any] = Field(default_factory=list, description="传给该 RPC 方法的 JSON 参数数组")


@register_capability(
    name="oa_rpc_readonly_call",
    kind="atomic",
    system="oa",
    summary="通用只读 RPC 原子调用器：从已发现的 3000+ 只读候选 RPC 方法中直接调用任意接口以探索新业务问题（写操作会被强制拦截）",
    input_model=OARpcReadonlyInput,
)
def oa_rpc_readonly_call(args: OARpcReadonlyInput) -> Dict[str, Any]:
    if not classify_readonly(args.method_name, default=False):
        return {
            "status": "blocked_non_readonly",
            "error": f"方法 '{args.manager_name}.{args.method_name}' 未通过只读安全规则校验，禁止调用。",
        }
    cat = _load_catalog()
    mgr_entry = next((m for m in cat["systems"]["oa"]["rpc_managers"] if m["manager"] == args.manager_name), None)
    if not mgr_entry or args.method_name not in mgr_entry["readonly_methods"]:
        return {
            "status": "not_in_readonly_catalog",
            "error": f"'{args.manager_name}.{args.method_name}' 不在已登记的只读 RPC 清单中。",
        }
    oa = OASessionManager()
    with oa.get_client() as client:
        resp = client.post(
            f"/seeyon/ajax.do?method=ajaxAction&managerName={args.manager_name}",
            data={"managerMethod": args.method_name, "arguments": json.dumps(args.arguments, ensure_ascii=False)},
            headers={"X-Requested-With": "XMLHttpRequest"},
        )
        resp.raise_for_status()
        try:
            result = resp.json()
        except Exception:
            result = resp.text[:4000]
    return {
        "status": "ok",
        "endpoint": f"{args.manager_name}.{args.method_name}",
        "result": result,
    }


class OAFormSchemaInput(BaseModel):
    template_name: str = Field(..., description="OA 流程表单模板名称（如：采购申请表、经费报销单、差旅费报销单、合同/协议审批表）")


@register_capability(
    name="oa_form_template_schema",
    kind="atomic",
    system="oa",
    summary="纯协议解析任意 OA 流程表单（CAP4）的完整字段结构、中文名称、控件类型、编辑权限与自动带出的默认值（不提交、不改数据）",
    input_model=OAFormSchemaInput,
)
def oa_form_template_schema(args: OAFormSchemaInput) -> Dict[str, Any]:
    import urllib.parse

    cat = _load_catalog()
    templates = [m for m in cat["systems"]["oa"]["business_menus"] if m["kind"] == "workflow_template_create"]
    target = next((t for t in templates if t["name"] == args.template_name or args.template_name in t["menu_path"]), None)
    if not target:
        return {
            "status": "error",
            "error": f"未找到名为 '{args.template_name}' 的流程表单模板",
            "sample_templates": [t["name"] for t in templates[:15]],
        }
    tid = target["params"].get("templateId")
    oa = OASessionManager()
    with oa.get_client() as client:
        r_nc = client.get(
            f"/seeyon/collaboration/collaboration.do?method=newColl&from=templateNewColl&templateId={tid}&showTab=true"
        )
        r_nc.raise_for_status()
        m_src = re.search(r"name='zwIframe'\s+src=\"([^\"]+)\"", r_nc.text)
        if not m_src:
            return {"status": "error", "error": "该模板不是 CAP4 表单或未找到表单入口 iframe"}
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
        r_ce.raise_for_status()
        ce_data = (r_ce.json().get("data") or {}).get("data") or {}

    fmain = (ce_data.get("tableInfo") or {}).get("formmain") or {}
    fields_out = []
    for fk, finfo in (fmain.get("fieldInfo") or {}).items():
        rel_info = finfo.get("relationInfo") or []
        enums = [
            {"id": str(e.get("id", "")), "label": e.get("showValue")}
            for e in (finfo.get("enums") or [])
            if isinstance(e, dict)
        ]
        item: Dict[str, Any] = {
            "field_key": fk,
            "label": finfo.get("display"),
            "input_type": finfo.get("inputType"),
            "auth": finfo.get("auth"),
            "original_auth": finfo.get("originalAuth"),
            "required": str(finfo.get("isNotNull", "0")) == "1",
            "default_value": finfo.get("value"),
        }
        if rel_info:
            item["relation_lookup"] = [
                {
                    "relation_ship_id": str(r.get("relationShipId", "")),
                    "button_name": r.get("buttonName"),
                    "main_selector": r.get("mainSelector"),
                }
                for r in rel_info
                if isinstance(r, dict)
            ]
        if enums:
            item["enum_options"] = enums
        fields_out.append(item)
    subtables = [
        {
            "table_name": sv.get("tableName"),
            "display": sv.get("display"),
            "table_auth": sv.get("tableAuth"),
            "field_count": len(sv.get("fieldInfo") or {}),
        }
        for sv in ((ce_data.get("tableInfo") or {}).get("formson") or [])
        if isinstance(sv, dict)
    ]
    return {
        "status": "ok",
        "template_name": target["name"],
        "template_id": tid,
        "menu_path": target["menu_path"],
        "form_name": (ce_data.get("formInfo") or {}).get("formName"),
        "master_table": fmain.get("tableName"),
        "editable_or_relation_field_count": sum(
            1 for f in fields_out if f["auth"] == "edit" or f.get("original_auth") == "edit" or f.get("relation_lookup")
        ),
        "required_fields": [f"{f['label']} ({f['field_key']})" for f in fields_out if f["required"]],
        "fields": fields_out,
        "subtables": subtables,
    }


class OAFormSaveDraftInput(BaseModel):
    template_name: str = Field(..., description="OA 流程表单模板名称（如：采购申请表、经费报销单、差旅费报销单）")
    subject: str = Field(..., description="草稿标题（建议带明确标识）")
    fields: Dict[str, Any] = Field(
        default_factory=dict,
        description="要填写的表单主表字段字典，支持直接传中文列名（如 {\"采购事由\": \"...\"}）或内部字段名（如 {\"field0012\": \"...\"}）",
    )


@register_capability(
    name="oa_form_save_draft",
    kind="atomic",
    system="oa",
    summary="【仅保存待发，绝不提交】纯 HTTP 协议填写任意 OA CAP4 流程表单并保存到『待发事项』草稿箱，支持中文列名自动映射并回查待发列表确认落库",
    input_model=OAFormSaveDraftInput,
)
def oa_form_save_draft(args: OAFormSaveDraftInput) -> Dict[str, Any]:
    import urllib.parse

    cat = _load_catalog()
    templates = [m for m in cat["systems"]["oa"]["business_menus"] if m["kind"] == "workflow_template_create"]
    target = next((t for t in templates if t["name"] == args.template_name or args.template_name in t["menu_path"]), None)
    if not target:
        return {
            "status": "error",
            "error": f"未找到名为 '{args.template_name}' 的流程表单模板",
            "sample_templates": [t["name"] for t in templates[:15]],
        }
    tid = target["params"].get("templateId")
    oa = OASessionManager()
    with oa.get_client() as client:
        # 1. Open newColl via pure HTTP to obtain fresh summaryId & form metadata
        r_nc = client.get(
            f"/seeyon/collaboration/collaboration.do?method=newColl&from=templateNewColl&templateId={tid}&showTab=true"
        )
        r_nc.raise_for_status()
        m_src = re.search(r"name='zwIframe'\s+src=\"([^\"]+)\"", r_nc.text)
        if not m_src:
            return {"status": "error", "error": "该模板不是 CAP4 表单或未找到表单入口 iframe"}
        q = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(m_src.group(1)).query))

        form_fields: Dict[str, str] = {}
        for m in re.finditer(r"<input\b([^>]+)>", r_nc.text, re.I):
            attrs = m.group(1)
            nm = re.search(r'name=["\']([^"\']+)["\']', attrs, re.I)
            if not nm:
                continue
            vm = re.search(r'value=["\']([^"\']*)["\']', attrs, re.I)
            if nm.group(1) not in form_fields:
                form_fields[nm.group(1)] = vm.group(1) if vm else ""
        summary_id = form_fields["id"]

        # 2. Initialize CAP4 form schema & defaults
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
        r_ce.raise_for_status()
        ce_data = (r_ce.json().get("data") or {}).get("data") or {}
        content = dict(ce_data["content"])
        content.update(
            {
                "moduleId": summary_id,
                "title": args.subject,
                "moduleTemplateId": tid,
                "isMerge": "1",
                "saveType": "5",
                "optType": "saveAs",
                "needCheckRule": "0",
                "needSn": "0",
                "needCheckCustom": "1",
            }
        )

        # 3. Map Chinese labels -> fieldXXXX keys, resolve enum labels -> enum IDs, and fill values
        fmain = ce_data["tableInfo"]["formmain"]
        tname = fmain["tableName"]
        field_info = fmain.get("fieldInfo") or {}
        label_to_key = {
            (finfo.get("display") or "").strip(): fk
            for fk, finfo in field_info.items()
        }
        main_data = {
            fk: ("" if finfo.get("value") is None else str(finfo.get("value")))
            for fk, finfo in field_info.items()
        }
        applied_fields: Dict[str, Any] = {}
        changed_keys: List[str] = []
        for k, v in (args.fields or {}).items():
            fk = k if k in main_data else label_to_key.get(k)
            if not fk:
                continue
            val_str = "" if v is None else str(v)
            # Auto-resolve enum display label -> enum ID
            enums = field_info.get(fk, {}).get("enums") or []
            if enums:
                matched_enum = next(
                    (e for e in enums if isinstance(e, dict) and (str(e.get("showValue", "")) == val_str or str(e.get("id", "")) == val_str)),
                    None,
                )
                if matched_enum:
                    val_str = str(matched_enum["id"])
            main_data[fk] = val_str
            changed_keys.append(fk)
            applied_fields[f"{k} ({fk})"] = val_str

        # 3.5 Run stateless CAP4 calculate to auto-compute linked/formula fields (e.g. 共计天数, totals)
        recalculated_fields: Dict[str, Any] = {}
        if changed_keys:
            calc_payload = {
                "formId": str(content["contentTemplateId"]),
                "formMasterDataId": str(content["contentDataId"]),
                "rightId": f"{ce_data['content']['viewId']}.{ce_data['content']['rightId']}",
                "moduleId": str(content["moduleId"]),
                "moduleType": "1",
                "viewState": "1",
                "triggerField": f"{tname}.{changed_keys[-1]}",
                "content": content,
                "attachments": [],
                tname: main_data,
            }
            try:
                rc = client.post("/seeyon/rest/cap4/form/calculate", json=calc_payload)
                if rc.status_code == 200:
                    m_delta = (((rc.json().get("data") or {}).get("data") or {}).get("tableData") or {}).get(tname) or {}
                    if isinstance(m_delta, dict):
                        for dfk, dval in m_delta.items():
                            if isinstance(dval, dict) and dval.get("value") not in (None, "") and dfk not in changed_keys:
                                main_data[dfk] = str(dval["value"])
                                label = (field_info.get(dfk) or {}).get("display") or dfk
                                recalculated_fields[f"{label} ({dfk})"] = dval.get("showValue") or dval["value"]
            except Exception:
                pass

        # Audit required fields (isNotNull == "1") so nothing is silently omitted
        missing_required = [
            f"{(fi.get('display') or fk)} ({fk})"
            for fk, fi in field_info.items()
            if str(fi.get("isNotNull", "0")) == "1" and not main_data.get(fk)
        ]

        save_payload: Dict[str, Any] = {
            "content": content,
            "attachments": [],
            tname: main_data,
        }
        for sv in (ce_data["tableInfo"].get("formson") or []):
            if isinstance(sv, dict) and sv.get("tableName"):
                save_payload[sv["tableName"]] = []

        # 4. Persist CAP4 form data via saveOrUpdate
        r_su = client.post("/seeyon/rest/cap4/form/saveOrUpdate", json=save_payload)
        r_su.raise_for_status()
        su_json = r_su.json()
        su_inner = (su_json.get("data") or {}).get("data") or {}
        if not su_inner:
            return {"status": "error", "stage": "saveOrUpdate", "message": (su_json.get("data") or {}).get("message")}
        saved_content = su_inner.get("content") or content

        # 5. Save collaboration envelope ONLY to WaitSend (saveDraft — NEVER send/submit!)
        col_main = dict(form_fields)
        col_main.update(
            {
                "id": summary_id,
                "subject": args.subject,
                "contentDataId": str(saved_content["contentDataId"]),
                "formRecordid": str(saved_content["contentDataId"]),
                "formAppid": str(saved_content["contentTemplateId"]),
                "contentZWID": str(saved_content["id"]),
                "contentSaveId": str(saved_content["id"]),
                "contentTemplateId": str(saved_content["contentTemplateId"]),
                "contentRightId": f"{ce_data['content']['viewId']}.{ce_data['content']['rightId']}",
                "bodyType": "20",
                "tembodyType": "20",
                "contentType": "20",
                "moduleType": "1",
                "tId": tid,
                "curTemId": tid,
                "saveAsFlag": "saveAsDraft",
            }
        )
        wf_def = {
            "process_desc_by": "", "process_xml": "", "readyObjectJSON": "",
            "process_info": "", "process_info_selectvalue": "", "process_subsetting": "",
            "moduleType": "1", "workflow_newflow_input": "", "process_rulecontent": "",
            "workflow_node_peoples_input": "", "workflow_node_condition_input": "",
            "processId": "", "caseId": "-1", "subObjectId": "-1", "currentNodeId": "-1",
            "process_message_data": "", "processChangeMessage": "", "process_event": "",
            "process_properties": "", "toReGo": "",
        }
        comment_deal = {
            "id": "", "pid": "0", "clevel": "1", "path": "00",
            "moduleType": "1", "moduleId": summary_id,
            "extAtt1": "", "relateInfo": "", "ctype": "-1",
            "content_coll": "",
        }
        r_sd = client.post(
            "/seeyon/collaboration/collaboration.do?method=saveDraft",
            data={
                "_json_params": json.dumps(
                    {
                        "workflow_definition": wf_def,
                        "assDocDomain": [],
                        "attFileDomain": [],
                        "colMainData": col_main,
                        "comment_deal": comment_deal,
                    },
                    ensure_ascii=False,
                )
            },
        )
        r_sd.raise_for_status()
        err_hit = re.findall(r'errorHandle\("([^"]+)"\)', r_sd.text)
        if err_hit:
            return {"status": "error", "stage": "saveDraft", "error": err_hit[0]}

        # 6. Independent verification in 待发事项 (getWaitSendList)
        ws = client.post(
            "/seeyon/ajax.do?method=ajaxAction&managerName=colManager",
            data={"managerMethod": "getWaitSendList", "arguments": json.dumps([{"page": 1, "size": 10}, {}])},
            headers={"X-Requested-With": "XMLHttpRequest"},
        ).json()
        verified_row = next(
            (row for row in (ws.get("data") or []) if str(row.get("summaryId")) == str(summary_id)),
            None,
        )

    return {
        "status": "ok" if verified_row else "unverified",
        "action": "save_draft_only (not_submitted)",
        "template_name": target["name"],
        "summary_id": summary_id,
        "affair_id": str(verified_row.get("affairId")) if verified_row else None,
        "content_data_id": str(saved_content["contentDataId"]),
        "subject": args.subject,
        "applied_fields": applied_fields,
        "recalculated_fields": recalculated_fields,
        "missing_required_fields": missing_required,
        "verified_in_waitsend": bool(verified_row),
        "waitsend_total": ws.get("total"),
    }


class OAFormCensusInput(BaseModel):
    limit: int = Field(default=0, ge=0, description="最多扫描模板数（0 表示全量扫描全部 61 张表单）")


@register_capability(
    name="oa_form_census",
    kind="atomic",
    system="oa",
    summary="【系统级普查】纯只读遍历 OA 全部流程表单模板，自动统计并输出控件类型、必填项、跨表关联、动态联动触发器、枚举与明细子表全景谱系",
    input_model=OAFormCensusInput,
)
def oa_form_census_tool(args: OAFormCensusInput) -> Dict[str, Any]:
    from .form_census import run_form_census

    res = run_form_census(limit=args.limit)
    return {
        "status": "ok",
        "elapsed_seconds": res["elapsed_seconds"],
        "summary": res["summary"],
        "errors_count": len(res["errors"]),
        "catalog_file": str(CATALOG_DIR / "form_census.json"),
    }


class OAFormLinkageProbeInput(BaseModel):
    template_name: str = Field(..., description="要探测动态联动规则的流程表单名称（如：采购申请表、差旅费报销单、经费报销单）")
    max_options_per_field: int = Field(default=4, ge=1, le=10, description="每个触发枚举字段最多探测的选项分支数")


@register_capability(
    name="oa_form_linkage_probe",
    kind="atomic",
    system="oa",
    summary="【动态状态机探测】无副作用自动探测表单触发字段在不同选项下的显隐、必填、级联选项与自动计算变化，自动生成表单状态转移规则",
    input_model=OAFormLinkageProbeInput,
)
def oa_form_linkage_probe_tool(args: OAFormLinkageProbeInput) -> Dict[str, Any]:
    from .linkage_probe import probe_form_linkage

    return probe_form_linkage(
        template_name=args.template_name,
        max_options_per_field=args.max_options_per_field,
    )


class OAFormRelationListInput(BaseModel):
    template_name: str = Field(..., description="包含关联字段的流程表单模板名称（如：出差申请单、采购申请表、经费报销单）")
    field_label: str = Field(..., description="关联字段的中文名称（如：项目名称）或内部字段名（如：field0035）")
    keyword: str = Field(default="", description="按任意列文本模糊过滤（如负责人姓名、项目编号或项目名称关键词）")
    max_rows: int = Field(default=500, ge=1, le=2000, description="最多拉取的关联记录总数")


@register_capability(
    name="oa_form_relation_list",
    kind="atomic",
    system="oa",
    summary="【通用跨表关联检索】通过 CAP4 `getFormRelationDatas` 接口拉取任意表单关联选择弹窗的全量候选数据（如全院 258 个项目清单），自动翻页并按关键词筛选",
    input_model=OAFormRelationListInput,
)
def oa_form_relation_list(args: OAFormRelationListInput) -> Dict[str, Any]:
    import urllib.parse

    cat = _load_catalog()
    templates = [m for m in cat["systems"]["oa"]["business_menus"] if m["kind"] == "workflow_template_create"]
    target = next((t for t in templates if t["name"] == args.template_name or args.template_name in t["menu_path"]), None)
    if not target:
        return {"status": "error", "error": f"未找到名为 '{args.template_name}' 的流程表单模板"}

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
                "moduleType": "1",
                "rightId": q.get("rightId"),
                "viewState": "1",
                "operateType": "0",
                "forceDb": True,
            },
        ).json()["data"]["data"]

        fmain = (ce.get("tableInfo") or {}).get("formmain") or {}
        field_info = fmain.get("fieldInfo") or {}
        fk = next(
            (k for k, fi in field_info.items() if k == args.field_label or (fi.get("display") or "").strip() == args.field_label),
            None,
        )
        if not fk or not (field_info[fk].get("relationInfo") or []):
            return {"status": "error", "error": f"字段 '{args.field_label}' 不存在或不是关联选择字段"}

        rel = field_info[fk]["relationInfo"][0]
        rel_id = str(rel["relationShipId"])
        content = ce["content"]

        all_rows: List[Dict[str, Any]] = []
        total = 0
        page = 1
        while len(all_rows) < args.max_rows:
            resp = client.post(
                "/seeyon/rest/cap4/form/getFormRelationDatas",
                json={
                    "relationShipId": rel_id,
                    "isMainSelecter": "1",
                    "selectedMasterDataId": "",
                    "templateId": str(content["contentTemplateId"]),
                    "fromDataId": str(content["contentDataId"]),
                    "fromRecordId": "",
                    "fromRelationAttr": fk,
                    "conditions": [],
                    "page": page,
                    "pageSize": 100,
                    "isInit": "1" if page == 1 else "0",
                    "isTree": False,
                },
            ).json()
            inner = resp.get("data") or {}
            if page == 1:
                total = int(inner.get("total") or 0)
            batch = inner.get("dataList") or inner.get("datas") or inner.get("data") or []
            if not batch:
                break
            all_rows.extend(batch)
            if len(all_rows) >= total:
                break
            page += 1

    matched = []
    kw = args.keyword.lower().strip()
    for row in all_rows:
        sdata = row.get("showData") or {}
        record = {"master_id": str(row.get("masterId") or row.get("dataId") or "")}
        for _cfk, cell in sdata.items():
            if isinstance(cell, dict):
                label = cell.get("display") or _cfk
                record[label] = cell.get("showValue")
        if kw and kw not in json.dumps(record, ensure_ascii=False).lower():
            continue
        matched.append(record)

    return {
        "status": "ok" if matched else "empty",
        "template_name": target["name"],
        "field": f"{field_info[fk].get('display')} ({fk})",
        "relation_ship_id": rel_id,
        "total_in_relation_source": total,
        "fetched_count": len(all_rows),
        "matched_count": len(matched),
        "items": matched,
    }


class GitProjectsInput(BaseModel):
    search: str = Field(default="", description="按仓库名称/路径搜索")
    per_page: int = Field(default=20, ge=1, le=100, description="返回数量上限")


@register_capability(
    name="git_projects_list",
    kind="atomic",
    system="gitlab",
    summary="查询当前授权账号在内网 GitLab 可访问的代码仓库列表与活跃时间",
    input_model=GitProjectsInput,
)
def git_projects_list(args: GitProjectsInput) -> Dict[str, Any]:
    git = GitLabSessionManager()
    with git.get_client() as client:
        params: Dict[str, Any] = {"per_page": args.per_page, "order_by": "last_activity_at", "sort": "desc"}
        if args.search:
            params["search"] = args.search
        resp = client.get("/api/v4/projects", params=params)
        resp.raise_for_status()
        projects = resp.json()
    items = [
        {
            "id": p.get("id"),
            "path_with_namespace": p.get("path_with_namespace"),
            "name": p.get("name"),
            "default_branch": p.get("default_branch"),
            "visibility": p.get("visibility"),
            "last_activity_at": p.get("last_activity_at"),
            "web_url": p.get("web_url"),
        }
        for p in projects
    ]
    return {
        "status": "ok" if items else "empty",
        "count": len(items),
        "projects": items,
    }


# ============================================================================
# 2. INDEPENDENT COMPOSED WORKFLOWS (剥离出 Agent 的确定性可复用工作流层)
# ============================================================================

def _extract_amount_from_subject(subject: str) -> Optional[Decimal]:
    """Extract standardized CNY amount embedded in OA bill subjects (e.g. '120,000.00', '100.00')."""
    candidates = re.findall(r"(?<![A-Za-z0-9])(\d{1,3}(?:,\d{3})*\.\d{2}|\d+\.\d{2})(?![A-Za-z0-9])", subject)
    if not candidates:
        return None
    try:
        return Decimal(candidates[-1].replace(",", ""))
    except InvalidOperation:
        return None


class BillSummaryWorkflowInput(BaseModel):
    box: Literal["sent", "done"] = Field(default="sent", description="扫描范围：sent(本人发起)/done(本人经办)")
    keyword: str = Field(default="", description="业务单据类型/供应商/主题词（如：合同、报销、差旅费、采购）")
    start_date: str = Field(default="2026-01-01", description="起始日期 YYYY-MM-DD（含，按发起日期 createDate 口径）")
    end_date_exclusive: str = Field(default="2027-01-01", description="截止日期 YYYY-MM-DD（不含，右开区间 [start, end)）")
    only_finished: bool = Field(default=False, description="是否仅纳入流程已完结（flowFinished=True）的单据")
    page_size: int = Field(default=50, ge=1, le=100, description="内部翻页批大小（改小如 10 结果也必须完全一致）")


@register_capability(
    name="workflow_oa_bill_summary",
    kind="workflow",
    system="oa",
    summary="【独立组合工作流】自动翻页拉取全量 OA 业务单据，按右开日期区间、关键词与完结状态口径去重核对并汇总含税/单据金额，确保跨页零遗漏与完整可追溯",
    input_model=BillSummaryWorkflowInput,
)
def workflow_oa_bill_summary(args: BillSummaryWorkflowInput) -> Dict[str, Any]:
    method = _BOX_METHOD_MAP[args.box]
    oa = OASessionManager()
    all_rows: List[Dict[str, Any]] = []
    pages_scanned = 0
    expected_total = 0

    with oa.get_client() as client:
        page = 1
        while True:
            resp = client.post(
                "/seeyon/ajax.do?method=ajaxAction&managerName=colManager",
                data={
                    "managerMethod": method,
                    "arguments": json.dumps([{"page": page, "size": args.page_size}, {}]),
                },
                headers={"X-Requested-With": "XMLHttpRequest"},
            )
            resp.raise_for_status()
            payload = resp.json()
            pages_scanned += 1
            expected_total = int(payload.get("total") or 0)
            total_pages = int(payload.get("pages") or 1)
            batch = payload.get("data") or []
            all_rows.extend(batch)
            if page >= total_pages or not batch:
                break
            page += 1

    # Deduplicate by summaryId while preserving order
    seen_summaries = set()
    included = []
    excluded_by_state = 0
    total_amount = Decimal("0.00")
    bills_with_parsed_amount = 0

    for r in all_rows:
        sid = str(r.get("summaryId") or r.get("affairId") or "")
        if not sid or sid in seen_summaries:
            continue
        seen_summaries.add(sid)

        subj = r.get("subject") or ""
        cdate = (r.get("createDate") or "")[:10]  # YYYY-MM-DD
        if not cdate or not (args.start_date <= cdate < args.end_date_exclusive):
            continue
        if args.keyword and args.keyword.lower() not in subj.lower():
            continue

        flow_finished = bool(r.get("flowFinished"))
        if args.only_finished and not flow_finished:
            excluded_by_state += 1
            continue

        amt = _extract_amount_from_subject(subj)
        if amt is not None:
            total_amount += amt
            bills_with_parsed_amount += 1

        included.append(
            {
                "summary_id": sid,
                "affair_id": str(r.get("affairId", "")),
                "create_date": r.get("createDate"),
                "flow_finished": flow_finished,
                "parsed_amount_cny": f"{amt:.2f}" if amt is not None else None,
                "subject": subj,
            }
        )

    complete = len(all_rows) >= expected_total
    return {
        "status": "ok" if included else "empty",
        "date_basis": "create_date_right_open_[start,end)",
        "box": args.box,
        "filter": {
            "keyword": args.keyword,
            "start_date": args.start_date,
            "end_date_exclusive": args.end_date_exclusive,
            "only_finished": args.only_finished,
        },
        "pagination_audit": {
            "page_size_used": args.page_size,
            "pages_scanned": pages_scanned,
            "raw_rows_fetched": len(all_rows),
            "box_reported_total": expected_total,
            "complete": complete,
        },
        "matched_bill_count": len(included),
        "excluded_unfinished_count": excluded_by_state,
        "bills_with_amount_count": bills_with_parsed_amount,
        "totals_by_currency": {"CNY": f"{total_amount:.2f}"},
        "matched_bills": included,
    }


class IpPortfolioWorkflowInput(BaseModel):
    department_keyword: str = Field(default="", description="按研究中心/部门名称过滤（如：大数据存储、安全大数据），留空汇总全部")


@register_capability(
    name="workflow_oa_ip_overview",
    kind="workflow",
    system="oa",
    summary="【独立组合工作流】自动串联『专利档案查询』与『软著档案查询』两张 Report4 报表，自动翻页拉全量记录并按所属研究中心与知识产权类型聚合统计",
    input_model=IpPortfolioWorkflowInput,
)
def workflow_oa_ip_overview(args: IpPortfolioWorkflowInput) -> Dict[str, Any]:
    def fetch_all_report_rows(report_name: str) -> tuple[List[Dict[str, Any]], int, bool]:
        page = 1
        acc: List[Dict[str, Any]] = []
        seen_ids = set()
        reported_total = 0
        while True:
            res = oa_report4_query(OAReport4QueryInput(report_name=report_name, page=page, page_size=100))
            if res["status"] == "error":
                break
            reported_total = res.get("total", 0)
            batch = res.get("rows") or []
            new_in_batch = 0
            for row in batch:
                rid = row.get("_row_id") or json.dumps(row, ensure_ascii=False, sort_keys=True)
                if rid not in seen_ids:
                    seen_ids.add(rid)
                    acc.append(row)
                    new_in_batch += 1
            if page >= res.get("pages", 1) or new_in_batch == 0:
                break
            page += 1
        return acc, reported_total, len(acc) == reported_total

    patents, patent_reported_total, patent_complete = fetch_all_report_rows("专利档案查询")
    softwares, sw_reported_total, sw_complete = fetch_all_report_rows("软著档案查询")

    by_dept: Dict[str, Dict[str, int]] = {}
    patent_types: Dict[str, int] = {}

    filtered_patents = []
    for p in patents:
        dept = str(p.get("所属部门") or p.get("申请部门") or p.get("部门") or next((v for k, v in p.items() if "部门" in k or "中心" in str(v)), "未标注"))
        if args.department_keyword and args.department_keyword.lower() not in dept.lower():
            continue
        filtered_patents.append(p)
        ptype = str(p.get("专利类型") or "其他")
        patent_types[ptype] = patent_types.get(ptype, 0) + 1
        by_dept.setdefault(dept, {"patents": 0, "software_copyrights": 0})["patents"] += 1

    filtered_softwares = []
    for s in softwares:
        dept = str(s.get("所属部门") or s.get("申请部门") or s.get("部门") or next((v for k, v in s.items() if "部门" in k or "中心" in str(v)), "未标注"))
        if args.department_keyword and args.department_keyword.lower() not in dept.lower():
            continue
        filtered_softwares.append(s)
        by_dept.setdefault(dept, {"patents": 0, "software_copyrights": 0})["software_copyrights"] += 1

    return {
        "status": "ok" if (filtered_patents or filtered_softwares) else "empty",
        "department_filter": args.department_keyword or "ALL",
        "completeness_audit": {
            "patents_fetched": len(patents),
            "patents_reported_total": patent_reported_total,
            "patents_complete": patent_complete,
            "software_fetched": len(softwares),
            "software_reported_total": sw_reported_total,
            "software_complete": sw_complete,
        },
        "patent_total": len(filtered_patents),
        "software_copyright_total": len(filtered_softwares),
        "patent_by_type": patent_types,
        "by_department": dict(sorted(by_dept.items(), key=lambda kv: -(kv[1]["patents"] + kv[1]["software_copyrights"]))),
        "sample_patents": filtered_patents[:3],
        "sample_software_copyrights": filtered_softwares[:3],
    }


class CrossSystemWorkspaceInput(BaseModel):
    recent_oa_limit: int = Field(default=5, ge=1, le=20, description="返回最近 OA 事项条数")
    recent_git_limit: int = Field(default=5, ge=1, le=20, description="返回最近活跃 GitLab 仓库数")


@register_capability(
    name="workflow_cross_system_workspace",
    kind="workflow",
    system="cross_system",
    summary="【跨系统组合工作流】一次调用同时串联内网致远 OA（当前待办 + 近期发起单据 + 银行档案核验）与内网 GitLab（当前研发身份 + 最近活跃代码库）",
    input_model=CrossSystemWorkspaceInput,
)
def workflow_cross_system_workspace(args: CrossSystemWorkspaceInput) -> Dict[str, Any]:
    pending = oa_collab_list(OACollabListInput(box="pending", page=1, page_size=args.recent_oa_limit))
    sent = oa_collab_list(OACollabListInput(box="sent", page=1, page_size=args.recent_oa_limit))
    bank = oa_cap4_archive_query(OACap4ArchiveInput(archive_name="银行账户档案", page=1, page_size=5))

    git = GitLabSessionManager()
    with git.get_client() as client:
        git_user = client.get("/api/v4/user").json()
    projects = git_projects_list(GitProjectsInput(per_page=args.recent_git_limit))

    return {
        "status": "ok",
        "user_identity": {
            "name": git_user.get("name"),
            "username": git_user.get("username"),
            "gitlab_state": git_user.get("state"),
        },
        "oa_pending_count": pending["total_in_box"],
        "oa_pending_items": pending["items"],
        "oa_sent_total": sent["total_in_box"],
        "oa_recent_sent": sent["items"],
        "oa_bank_archive_records": bank.get("rows", []),
        "gitlab_recent_projects": projects["projects"],
    }
