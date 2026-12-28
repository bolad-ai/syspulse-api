import ipaddress
import re
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

SECRET_PATTERNS = [
    (r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(-----END [A-Z ]*PRIVATE KEY-----|\Z)",
     "[PRIVATE_KEY]"),
    (r"(?i)\b(authorization\s*[:=]\s*)(?:(?:bearer|basic|token)\s+)?[^\s,;\"']+", r"\1[SECRET]"),
    (r"(?i)\b(bearer)\s+[\w.~+/=-]+", r"\1 [SECRET]"),
    (r"(?i)((?:password|passwd|pwd|secret|token|api[_-]?key|cookie)[\"']?\s*[:=]\s*)"
     r"(\"[^\"]*\"|'[^']*'|[^\s,;&]+)", r"\1[SECRET]"),
    (r"\b(AIza[\w-]{20,}|AQ\.[\w-]{20,}|gh[pousr]_\w{20,}|AKIA[A-Z0-9]{16})", "[SECRET]"),
    (r"\beyJ[\w-]+\.[\w-]+\.[\w-]+", "[JWT]"),
    (r"(\w+://)[^/\s:@]+:[^/\s@]+@", r"\1[SECRET]@"),
    (r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b", "[EMAIL]"),
    (r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b", "[MAC]"),
]
KEEP_IPS = {"0.0.0.0", "127.0.0.1", "::", "::1"}
IP_CANDIDATE = re.compile(r"(?<![\w.])(?:(?:\d{1,3}\.){3}\d{1,3}|[0-9A-Fa-f]*:[0-9A-Fa-f:.]+)")


def _mask_ip(match: re.Match) -> str:
    text = match.group()
    core = text.rstrip(".")
    if core.count(":") == 1:  # IPv4:port
        core = core.split(":")[0]
    try:
        ipaddress.ip_address(core)
    except ValueError:
        return text
    return text if core in KEEP_IPS else "[IP]" + text[len(core):]


def redact(text: str) -> str:
    for pattern, replacement in SECRET_PATTERNS:
        text = re.sub(pattern, replacement, text, flags=re.DOTALL)
    return IP_CANDIDATE.sub(_mask_ip, text)


def redact_data(value: Any) -> Any:
    if isinstance(value, str):
        return redact(value)
    if isinstance(value, list):
        return [redact_data(v) for v in value]
    if isinstance(value, dict):
        return {k: redact_data(v) for k, v in value.items()}
    return value


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Usage(Strict):
    total_bytes: int = Field(ge=0)
    percent: float = Field(ge=0, le=100)


class Interface(Strict):
    name: str
    is_up: bool
    errors: int = Field(ge=0)
    drops: int = Field(ge=0)


class Port(Strict):
    address: str
    port: int = Field(ge=0, le=65535)


class Probe(Strict):
    url: str
    dns_ms: float | None = None
    tcp_ms: float | None = None
    tls_ms: float | None = None
    http_ms: float | None = None
    status: int | None = None
    error: str | None = None


class Snapshot(Strict):
    collected_at: datetime
    platform: str
    cpu_percent: float = Field(ge=0, le=100)
    memory: Usage
    disk: Usage
    interfaces: list[Interface] = Field(max_length=100)
    listening_ports: list[Port] = Field(max_length=200)
    probes: list[Probe] = Field(max_length=10)
    logs: list[str] = Field(default=[], max_length=200)
    warnings: list[str] = Field(default=[], max_length=20)


class SummarizeRequest(Strict):
    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "example": {
                "log_excerpt": "ERROR write failed: No space left on device"
            }
        },
    )

    snapshot: Snapshot | None = None  # omitted: collect from this host
    log_excerpt: str = Field(default="", max_length=10_000)


class IncidentBrief(Strict):
    severity: Literal["ok", "low", "medium", "high", "critical"]
    summary: str = Field(max_length=1500)
    evidence: list[str] = Field(max_length=10)
    remediation_checklist: list[str] = Field(max_length=10)
