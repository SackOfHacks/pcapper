"""State and small helpers that all renderers share: how much to print, and how
secrets are shown."""

from __future__ import annotations

from ..coloring import severity_rank
from ..utils import display_safe, output_redaction_enabled, redact_sensitive_text

_VERBOSE_OUTPUT = False
_QUIET_MODE = False  # for programs that read the report: no hints about -v


def set_verbose_output(enabled: bool) -> None:
    global _VERBOSE_OUTPUT
    _VERBOSE_OUTPUT = enabled


def set_quiet_mode(enabled: bool) -> None:
    global _QUIET_MODE
    _QUIET_MODE = enabled


def _verbose_output() -> bool:
    return _VERBOSE_OUTPUT


def _quiet_mode() -> bool:
    return _QUIET_MODE


def _redact_secret(value: str | None) -> str:
    text = str(value or "").strip()
    return display_safe("[REDACTED]" if text and output_redaction_enabled() else text) or "-"


def _redact_in_text(text: str) -> str:
    text = str(text or "")
    if output_redaction_enabled():
        text = redact_sensitive_text(text)
    return display_safe(text)


def _filtered_detections(summary, verbose: bool) -> list[dict[str, object]]:
    """The findings a report lists: the informational ones only with -v."""
    detections = list(getattr(summary, "detections", []) or [])
    return detections if verbose else [item for item in detections if severity_rank(item.get("severity") or "info") > 0]


def _conv_value(conv: object, name: str, default: object | None = None) -> object | None:
    if isinstance(conv, dict):
        return conv.get(name, default)
    return getattr(conv, name, default)
