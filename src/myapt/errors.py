# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Semantic exit codes, structured errors, and credential redaction helpers."""

from __future__ import annotations

import re
from enum import IntEnum
from typing import Any

_URL_CREDS_RE = re.compile(
    r"(https?://)([^/\s:@]+(?::[^/\s@]*)?)@",
    re.IGNORECASE,
)
_AUTH_HEADER_RE = re.compile(
    r"(?im)\b((?:Proxy-)?Authorization\s*:\s*)(?:(?:Basic|Bearer|Digest|Token)\s+)?[^\r\n]+",
)


class ExitCode(IntEnum):
    """Deterministic semantic exit codes aligned with Ops-11X contracts."""

    OK = 0
    GENERIC_ERROR = 1
    USAGE_ERROR = 2
    NETWORK_INTEGRITY_ERROR = 4
    PARTIAL_OR_MISSING = 5
    GUARDRAIL_BLOCKED = 6


class MyAptError(Exception):
    """Structured error carrying exit code, sanitized message, data, and hints."""

    def __init__(
        self,
        exit_code: ExitCode,
        message: str,
        *,
        hints: tuple[str, ...] = (),
        data: dict[str, Any] | None = None,
    ) -> None:
        self.exit_code = exit_code
        self.message = redact_secrets(message)
        self.hints = tuple(redact_secrets(h) for h in hints)
        self.data: dict[str, Any] = redact_mapping(data) if data else {}
        super().__init__(self.message)


def redact_secrets(text: str) -> str:
    """Redact credentials embedded in HTTP(S) URLs and authorization headers."""
    masked = _URL_CREDS_RE.sub(r"\1***:***@", text)
    return _AUTH_HEADER_RE.sub(r"\1[REDACTED]", masked)


def _redact_sequence(obj: list[Any] | tuple[Any, ...]) -> Any:
    items = [redact_mapping(item) for item in obj]
    return tuple(items) if isinstance(obj, tuple) else items


def redact_mapping(obj: Any) -> Any:
    """Recursively redact sensitive credentials from nested JSON-compatible data."""
    if isinstance(obj, str):
        return redact_secrets(obj)
    if isinstance(obj, dict):
        return {k: redact_mapping(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return _redact_sequence(obj)
    return obj
