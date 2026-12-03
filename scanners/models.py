from __future__ import annotations

import math
from dataclasses import dataclass, field, asdict
from typing import Any, Dict, List, Optional


SEVERITY_ORDER = {
    "CRITICAL": 5,
    "HIGH": 4,
    "MEDIUM": 3,
    "LOW": 2,
    "INFO": 1,
    "PASS": 0,
}

SEVERITY_SCORE_WEIGHT = {
    "CRITICAL": 45,
    "HIGH": 25,
    "MEDIUM": 12,
    "LOW": 5,
    "INFO": 0,
    "PASS": 0,
}


@dataclass
class Evidence:
    """Exact, transparent proof of why a check triggered."""
    label: str
    value: str
    offset: Optional[int] = None          # Byte offset in file
    line: Optional[int] = None            # Line number (for text/scripts)
    hex_context: Optional[str] = None     # Hex + ASCII dump around offset
    code_context: Optional[List[Dict[str, Any]]] = None  # 5-line code window [{line, text, match, highlight}]

    def to_dict(self) -> Dict[str, Any]:
        d: Dict[str, Any] = {
            "label": self.label,
            "value": self.value,
        }
        if self.offset is not None:
            d["offset"] = self.offset
            d["offset_hex"] = f"0x{self.offset:08X}"
        if self.line is not None:
            d["line"] = self.line
        if self.hex_context:
            d["hex_context"] = self.hex_context
        if self.code_context:
            d["code_context"] = self.code_context
        return d


@dataclass
class Finding:
    """A single transparent check result (pass, info, or failure)."""
    check_id: str
    engine: str
    title: str
    severity: str                         # CRITICAL, HIGH, MEDIUM, LOW, INFO, PASS
    category: str                         # e.g., YARA, PE Analysis, Office Macros, PDF, Archive, Script, Identity
    description: str                      # Clear explanation of WHAT failed and WHY it matters
    evidence: List[Evidence] = field(default_factory=list)
    recommendation: str = ""
    score_impact: Optional[int] = None
    source_path: str = ""                 # Non-empty for recursive inner archive files (e.g. a.zip -> b.pdf)

    def __post_init__(self):
        self.severity = self.severity.upper()
        if self.score_impact is None:
            self.score_impact = SEVERITY_SCORE_WEIGHT.get(self.severity, 0)

    def to_dict(self) -> Dict[str, Any]:
        d = {
            "check_id": self.check_id,
            "engine": self.engine,
            "title": self.title,
            "severity": self.severity,
            "category": self.category,
            "description": self.description,
            "evidence": [e.to_dict() for e in self.evidence],
            "recommendation": self.recommendation,
            "score_impact": self.score_impact,
        }
        if self.source_path:
            d["source_path"] = self.source_path
        return d


@dataclass
class EngineResult:
    """Result returned by a single offline scanning engine."""
    engine: str
    status: str                           # "completed", "skipped", "error"
    duration_ms: float = 0.0
    summary: str = ""
    findings: List[Finding] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "engine": self.engine,
            "status": self.status,
            "duration_ms": round(self.duration_ms, 2),
            "summary": self.summary,
            "findings": [f.to_dict() for f in self.findings],
            "metadata": self.metadata,
        }


def shannon_entropy(data: bytes) -> float:
    """Calculate Shannon entropy (0.0 to 8.0) of a byte sequence."""
    if not data:
        return 0.0
    length = len(data)
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    entropy = 0.0
    for count in counts:
        if count:
            p = count / length
            entropy -= p * math.log2(p)
    return round(entropy, 4)


def hex_dump_context(data: bytes, offset: int, before: int = 16, after: int = 48) -> str:
    """Return a clean hex + ASCII snippet around a byte offset."""
    if offset < 0 or offset >= len(data):
        return ""
    start = max(0, (offset - before) & ~0xF)
    end = min(len(data), offset + after)
    lines = []
    for addr in range(start, end, 16):
        chunk = data[addr:addr + 16]
        hex_part = " ".join(f"{b:02X}" for b in chunk)
        ascii_part = "".join(chr(b) if 32 <= b <= 126 else "." for b in chunk)
        marker = " <<<" if addr <= offset < addr + 16 else ""
        lines.append(f"0x{addr:08X}  {hex_part:<47}  |{ascii_part}|{marker}")
    return "\n".join(lines)
