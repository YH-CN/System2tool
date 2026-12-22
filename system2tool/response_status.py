"""Shared response checks for stored samples and live calls."""
import json
import re
from typing import Any, Optional, Tuple

import httpx


def _looks_like_login_redirect_body(data_or_text: Any) -> bool:
    if not isinstance(data_or_text, str):
        return False
    head = data_or_text[:600].lower()
    return (
        ("location.href" in head and "login" in head)
        or "请重新登录" in head
        or ("session" in head and "expired" in head)
    )


def _evaluate_response_status(http_status: int, data: Any, protocol: str) -> Tuple[str, Optional[str]]:
    if not (200 <= http_status < 300):
        return "http_error", f"HTTP {http_status}"

    if _looks_like_login_redirect_body(data):
        return "auth_error", "HTTP 200 response redirected to login page (session expired)"

    if protocol == "graphql" and isinstance(data, dict) and data.get("errors"):
        return "business_error", f"GraphQL error: {json.dumps(data['errors'], ensure_ascii=False)[:300]}"

    if isinstance(data, dict):
        if data.get("success") is False or data.get("ok") is False or data.get("isError") is True:
            msg = data.get("message") or data.get("error") or data.get("errMsg") or data.get("msg") or "explicit business failure"
            return "business_error", f"HTTP {http_status} business error: {msg}"
        code = data.get("code")
        if isinstance(code, str) and re.fullmatch(r"[0-9]{1,9}", code.strip()):
            code = int(code)
        if (
            isinstance(code, int)
            and not isinstance(code, bool)
            and code not in (0, 200, 201)
            and data.get("data") in (None, "", [], {})
            and any(k in data for k in ("error", "errMsg", "message", "msg", "detail"))
        ):
            msg = data.get("message") or data.get("error") or data.get("errMsg") or data.get("msg") or data.get("detail")
            return "business_error", f"HTTP {http_status} business error (code={code}): {msg}"

    return "ok", None


def sample_succeeded(response: httpx.Response) -> bool:
    try:
        data = response.json()
    except ValueError:
        if "json" in response.headers.get("content-type", "").lower():
            return False
        data = response.text[:4000]
    return _evaluate_response_status(response.status_code, data, "rest")[0] == "ok"
