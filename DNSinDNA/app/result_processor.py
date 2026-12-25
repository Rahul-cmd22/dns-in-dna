"""Presentation-safe processing with no scores or verdicts."""

from app.models import AnalysisResult


def display_rows(findings) -> list[tuple[str, str, str, str, str]]:
    return [
        (item.label, item.value, item.explanation, item.how_to_read, item.learning_note)
        for item in findings
    ]
