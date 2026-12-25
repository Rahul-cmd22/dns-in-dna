"""Shared result models."""

from dataclasses import dataclass, field


@dataclass(slots=True)
class Finding:
    label: str
    value: str
    explanation: str
    how_to_read: str = "Read the observed value as reported; it may change between analyses."
    learning_note: str = "This is a factual observation, not a score or safety verdict."


@dataclass(slots=True)
class AnalysisResult:
    findings: list[Finding] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    sections: dict[str, list[Finding]] = field(default_factory=dict)
