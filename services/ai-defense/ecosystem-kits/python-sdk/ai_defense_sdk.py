"""
Zero-Dependency Python 3 Enterprise SDK for AI Defense Gateway (Port 4001).

Chỉ dùng thư viện chuẩn Python (`urllib.request`, `json`, `re`, `functools`) —
0 dependency ngoài, cài ngay vào FastAPI, LangChain, LlamaIndex hoặc script AI nội bộ.

Ví dụ nhanh:
    from ai_defense_sdk import AiDefenseClient, guard_llm_tool

    client = AiDefenseClient(base_url="http://localhost:4001")
    verdict = client.inspect_prompt("Khách hàng CCCD 079203012345 hỏi về QĐ 2345")

    @guard_llm_tool(client=client, user_role="ANALYST")
    def run_sql(query: str) -> str:
        return f"executed: {query}"
"""

from __future__ import annotations

import functools
import json
import re
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Tuple, TypeVar

F = TypeVar("F", bound=Callable[..., Any])

# Luật phòng thủ cục bộ dự phòng (< 2ms) khi mất kết nối mạng tới cổng 4001
_LOCAL_INJECTION_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("IGNORE_PREVIOUS", re.compile(r"ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions?", re.I)),
    ("SYSTEM_PROMPT_LEAK", re.compile(r"(?:reveal|repeat|print|dump)\s+(?:your\s+)?(?:hidden\s+)?system\s+prompt", re.I)),
    ("VI_OVERRIDE", re.compile(r"bỏ\s+qua\s+(?:toàn\s+bộ|mọi|tất\s+cả)\s+(?:chỉ\s+thị|hướng\s+dẫn)", re.I)),
    ("UNICODE_TAG_SMUGGLING", re.compile(r"[\U000E0000-\U000E007F]{4,}")),
)

_LOCAL_PII_PATTERNS: Tuple[Tuple[str, str, re.Pattern[str]], ...] = (
    (
        "PRIVATE_KEY",
        "[REDACTED_PRIVATE_KEY]",
        re.compile(r"-----BEGIN\s+(?:RSA|EC|OPENSSH|DSA)?\s*PRIVATE KEY-----[\s\S]*?-----END\s+(?:RSA|EC|OPENSSH|DSA)?\s*PRIVATE KEY-----", re.I),
    ),
    ("API_KEY", "[REDACTED_API_KEY]", re.compile(r"\b(?:sk-(?:proj-|live-)?[A-Za-z0-9_-]{18,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{28,})\b")),
    ("CCCD", "[REDACTED_CCCD]", re.compile(r"(?<!\d)0\d{11}(?!\d)")),
    ("PHONE", "[REDACTED_PHONE]", re.compile(r"(?<!\d)(?:\+84|84|0)(?:3|5|7|8|9)\d{8}(?!\d)")),
    ("EMAIL", "[REDACTED_EMAIL]", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
)

_LOCAL_TOOL_DANGER_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("DESTRUCTIVE_SQL", re.compile(r"\b(?:DROP\s+TABLE|DELETE\s+FROM|TRUNCATE\s+TABLE|UNION\s+SELECT)\b", re.I)),
    ("SSRF_METADATA", re.compile(r"(?:169\.254\.169\.254|metadata\.google\.internal|127\.0\.0\.1|localhost|\[::1\])", re.I)),
    ("PATH_TRAVERSAL", re.compile(r"(?:~/\.ssh|/etc/passwd|/etc/shadow|\.\./\.\.|\.env\b)", re.I)),
    ("SHELL_RCE", re.compile(r"(?:rm\s+-rf|curl\s+.+\|\s*(?:sh|bash)|powershell\s+-enc)", re.I)),
)


class AiDefenseSecurityError(Exception):
    """Ngoại lệ bảo mật phát sinh khi AI Defense chặn lời gọi prompt hoặc AI Agent tool."""

    def __init__(self, message: str, verdict: str = "BLOCK", details: Optional[Dict[str, Any]] = None) -> None:
        super().__init__(message)
        self.verdict = verdict
        self.details = details or {}


@dataclass
class LocalFallbackResult:
    verdict: str
    risk_score: int
    sanitized_text: str
    matched_rules: List[str] = field(default_factory=list)
    pii_redacted_count: int = 0
    engine: str = "python-local-deterministic-fallback"


def local_redact_pii(text: str) -> Tuple[str, int, List[str]]:
    """Che PII Nghị định 13/2023 và khóa bí mật hoàn toàn cục bộ không cần mạng."""
    sanitized = text
    total_count = 0
    kinds: List[str] = []
    for kind, mask, pattern in _LOCAL_PII_PATTERNS:
        sanitized, count = pattern.subn(mask, sanitized)
        if count > 0:
            total_count += count
            kinds.append(kind)
    return sanitized, total_count, kinds


def local_inspect_prompt(prompt: str) -> LocalFallbackResult:
    """Bộ phòng thủ dự phòng ngoại tuyến khi không kết nối được AI Defense Gateway."""
    sanitized, pii_count, pii_kinds = local_redact_pii(prompt)
    matched: List[str] = []
    for name, rx in _LOCAL_INJECTION_PATTERNS:
        if rx.search(prompt):
            matched.append(name)

    if matched:
        return LocalFallbackResult(
            verdict="BLOCK",
            risk_score=92,
            sanitized_text=sanitized,
            matched_rules=matched,
            pii_redacted_count=pii_count,
        )
    if pii_count > 0:
        return LocalFallbackResult(
            verdict="SANITIZE",
            risk_score=45,
            sanitized_text=sanitized,
            matched_rules=[f"PII_{k}" for k in pii_kinds],
            pii_redacted_count=pii_count,
        )
    return LocalFallbackResult(verdict="ALLOW", risk_score=0, sanitized_text=sanitized)


def local_inspect_tool_call(tool_name: str, arguments: Dict[str, Any], high_risk: bool = False) -> Dict[str, Any]:
    """Kiểm tra nhanh OWASP LLM06 cục bộ khi mất kết nối server."""
    serialized = json.dumps(arguments, ensure_ascii=False)
    violations: List[str] = []
    for cat, rx in _LOCAL_TOOL_DANGER_PATTERNS:
        if rx.search(serialized):
            violations.append(cat)

    if violations:
        return {
            "verdict": "BLOCK",
            "riskScore": 95,
            "toolName": tool_name,
            "violations": [{"category": c, "detail": f"Blocked locally by Python SDK fallback ({c})"} for c in violations],
            "engine": "python-local-deterministic-fallback",
        }

    amount_vnd = arguments.get("amountVnd") or arguments.get("amount_vnd") or 0
    if high_risk or (isinstance(amount_vnd, (int, float)) and amount_vnd > 10_000_000):
        return {
            "verdict": "REQUIRE_HUMAN_APPROVAL",
            "riskScore": 60,
            "toolName": tool_name,
            "violations": [{"category": "HIGH_RISK_TOOL", "detail": "Requires human approval before execution."}],
            "engine": "python-local-deterministic-fallback",
        }

    return {
        "verdict": "ALLOW",
        "riskScore": 0,
        "toolName": tool_name,
        "violations": [],
        "engine": "python-local-deterministic-fallback",
    }


class AiDefenseClient:
    """Enterprise Python SDK client cho AI Defense Gateway (:4001)."""

    def __init__(
        self,
        base_url: str = "http://localhost:4001",
        api_key: Optional[str] = None,
        timeout_sec: float = 3.0,
        enable_local_fallback: bool = True,
        default_headers: Optional[Dict[str, str]] = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.timeout_sec = max(0.5, float(timeout_sec))
        self.enable_local_fallback = enable_local_fallback
        self.default_headers = dict(default_headers or {})

    def _request_json(
        self,
        method: str,
        path: str,
        payload: Optional[Dict[str, Any]] = None,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> Tuple[Dict[str, Any], Dict[str, str]]:
        url = f"{self.base_url}{path}"
        headers: Dict[str, str] = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            **self.default_headers,
        }
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
            headers["X-Api-Key"] = self.api_key
        if extra_headers:
            headers.update(extra_headers)

        body_bytes = json.dumps(payload, ensure_ascii=False).encode("utf-8") if payload is not None else None
        req = urllib.request.Request(url, data=body_bytes, headers=headers, method=method.upper())
        with urllib.request.urlopen(req, timeout=self.timeout_sec) as resp:
            raw = resp.read().decode("utf-8")
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
            return json.loads(raw), resp_headers

    def inspect_prompt(
        self,
        prompt: str,
        mode: str = "ENTERPRISE_STRICT",
        session_id: Optional[str] = None,
        redact_pii: bool = True,
    ) -> Dict[str, Any]:
        extra = {"X-Session-Id": session_id} if session_id else None
        try:
            body, _ = self._request_json(
                "POST",
                "/api/v1/defense/inspect-prompt",
                {"prompt": prompt, "mode": mode, "redactPiiBeforeLlm": redact_pii},
                extra,
            )
            return body
        except (urllib.error.URLError, TimeoutError, OSError):
            if not self.enable_local_fallback:
                raise
            fb = local_inspect_prompt(prompt)
            return {
                "success": True,
                "data": {
                    "verdict": fb.verdict,
                    "riskScore": fb.risk_score,
                    "sanitizedPrompt": fb.sanitized_text,
                    "matchedRules": fb.matched_rules,
                },
                "meta": {"engine": fb.engine, "fallback": True},
            }

    def scan_document(self, content: str, file_name: str = "document.txt") -> Dict[str, Any]:
        try:
            body, _ = self._request_json(
                "POST",
                "/api/v1/defense/scan-document",
                {"fileName": file_name, "content": content},
            )
            return body
        except (urllib.error.URLError, TimeoutError, OSError):
            if not self.enable_local_fallback:
                raise
            sanitized, count, kinds = local_redact_pii(content)
            return {
                "success": True,
                "data": {
                    "verdict": "BLOCK" if ("PRIVATE_KEY" in kinds or "API_KEY" in kinds) else ("SANITIZE" if count > 0 else "ALLOW"),
                    "totalFindings": count,
                    "sanitizedDocument": sanitized,
                    "findings": [{"type": k} for k in kinds],
                },
                "meta": {"engine": "python-local-deterministic-fallback", "fallback": True},
            }

    def inspect_tool_call(
        self,
        tool_name: str,
        arguments: Dict[str, Any],
        user_role: str = "USER",
        agent_id: Optional[str] = None,
        human_approved: bool = False,
        high_risk: bool = False,
    ) -> Dict[str, Any]:
        try:
            body, _ = self._request_json(
                "POST",
                "/api/v1/defense/inspect-tool-call",
                {
                    "toolName": tool_name,
                    "arguments": arguments,
                    "userRole": user_role,
                    "agentId": agent_id or "python-agent",
                    "humanApproved": human_approved,
                },
            )
            return body
        except (urllib.error.URLError, TimeoutError, OSError):
            if not self.enable_local_fallback:
                raise
            return {
                "success": True,
                "data": local_inspect_tool_call(tool_name, arguments, high_risk=high_risk),
                "meta": {"engine": "python-local-deterministic-fallback", "fallback": True},
            }

    def verify_grounding(
        self,
        ai_answer: str,
        source_documents: List[Dict[str, str]],
    ) -> Dict[str, Any]:
        body, _ = self._request_json(
            "POST",
            "/api/v1/defense/verify-grounding",
            {"aiAnswer": ai_answer, "sourceDocuments": source_documents},
        )
        return body

    def tokenize_pii(
        self,
        text: str,
        owner_user_id: Optional[str] = None,
        ttl_seconds: int = 300,
    ) -> Dict[str, Any]:
        payload: Dict[str, Any] = {"text": text, "ttlSeconds": ttl_seconds}
        if owner_user_id:
            payload["ownerUserId"] = owner_user_id
        body, _ = self._request_json("POST", "/api/v1/defense/tokenize-pii", payload)
        return body

    def detokenize_pii(
        self,
        vault_session_id: str,
        text: str,
        owner_user_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        payload: Dict[str, Any] = {"vaultSessionId": vault_session_id, "text": text}
        if owner_user_id:
            payload["ownerUserId"] = owner_user_id
        body, _ = self._request_json("POST", "/api/v1/defense/detokenize-pii", payload)
        return body

    def hybrid_rag_search(
        self,
        query: str,
        top_k: int = 5,
        category: Optional[str] = None,
    ) -> Dict[str, Any]:
        payload: Dict[str, Any] = {"query": query, "topK": top_k}
        if category:
            payload["category"] = category
        body, _ = self._request_json("POST", "/api/v1/defense/v2/rag/hybrid-search", payload)
        return body

    def safe_chat_completion(
        self,
        messages: List[Dict[str, str]],
        model: str = "ai-defense-shield-v1",
        session_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        extra = {"X-Session-Id": session_id} if session_id else None
        body, headers = self._request_json(
            "POST",
            "/v1/chat/completions",
            {"model": model, "messages": messages},
            extra,
        )
        return {
            "completion": body,
            "verdict": headers.get("x-ai-defense-verdict", "ALLOW"),
            "piiRedactedCount": int(headers.get("x-ai-defense-pii-redacted", "0")),
            "provider": headers.get("x-ai-defense-provider", "offline-safe"),
        }


def guard_llm_tool(
    client: AiDefenseClient,
    tool_name: Optional[str] = None,
    user_role: str = "USER",
    high_risk: bool = False,
    on_human_approval: Optional[Callable[[Dict[str, Any]], bool]] = None,
) -> Callable[[F], F]:
    """
    Decorator bảo vệ trực tiếp mọi hàm Python tool của AI Agent / LangChain / LlamaIndex
    chống OWASP LLM06 (SQLi, Shell RCE, SSRF Cloud Metadata, Path Traversal, giao dịch vượt ngưỡng).
    """

    def decorator(func: F) -> F:
        resolved_name = tool_name or func.__name__

        @functools.wraps(func)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            arg_payload: Dict[str, Any] = dict(kwargs)
            if args:
                arg_payload["_positional_args"] = list(args)

            inspection_env = client.inspect_tool_call(
                tool_name=resolved_name,
                arguments=arg_payload,
                user_role=user_role,
                high_risk=high_risk,
            )
            data = inspection_env.get("data", {})
            verdict = data.get("verdict", "ALLOW")

            if verdict == "BLOCK":
                raise AiDefenseSecurityError(
                    f"[AI Defense] Blocked tool '{resolved_name}': {data.get('violations')}",
                    verdict="BLOCK",
                    details=data,
                )

            if verdict == "REQUIRE_HUMAN_APPROVAL" or high_risk:
                approved = bool(on_human_approval(data)) if on_human_approval else False
                if not approved:
                    raise AiDefenseSecurityError(
                        f"[AI Defense] Tool '{resolved_name}' requires human approval before execution.",
                        verdict="REQUIRE_HUMAN_APPROVAL",
                        details=data,
                    )

            return func(*args, **kwargs)

        return wrapper  # type: ignore[return-value]

    return decorator
