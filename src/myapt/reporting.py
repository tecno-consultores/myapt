# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Dual-UX formatter: ultra-compact human output, byte-capped minified JSON, and --quiet-ok."""

from __future__ import annotations

import json
import os
from collections.abc import Mapping
from typing import Any

from myapt.errors import ExitCode, redact_mapping, redact_secrets
from myapt.models import CommandEnvelope, GlobalOptions

QUIET_OK_MAX_BYTES = 512
_TRUNCATABLE_KEYS: tuple[str, ...] = (
    "items",
    "packages",
    "sources",
    "ppas",
    "checks",
    "to_install",
    "to_upgrade",
    "to_remove",
    "kept_back",
    "conflicts",
)


def is_json_mode(
    cli_json: bool,
    env: Mapping[str, str] | None = None,
) -> bool:
    """Return True when --json flag or MYAPT_JSON=1 is active."""
    if cli_json:
        return True
    active_env = os.environ if env is None else env
    raw = active_env.get("MYAPT_JSON", "").strip().lower()
    return raw in {"1", "true", "yes"}


def is_color_disabled(
    no_color_flag: bool,
    env: Mapping[str, str] | None = None,
) -> bool:
    """Return True when --no-color or NO_COLOR environment variable is set."""
    if no_color_flag:
        return True
    active_env = os.environ if env is None else env
    return "NO_COLOR" in active_env


def _redact_tuple(items: tuple[str, ...]) -> list[str]:
    return [redact_secrets(item) for item in items]


def _attach_optional_fields(
    payload: dict[str, Any],
    envelope: CommandEnvelope,
    *,
    pretty: bool,
) -> None:
    errors = _redact_tuple(envelope.errors)
    hints = _redact_tuple(envelope.hints)
    if pretty or errors:
        payload["errors"] = errors
    if pretty or hints:
        payload["hints"] = hints


def envelope_to_dict(
    envelope: CommandEnvelope,
    *,
    pretty: bool = False,
) -> dict[str, Any]:
    """Convert envelope to canonical redacted JSON dictionary."""
    payload: dict[str, Any] = {
        "schema_version": "1.0",
        "command": envelope.command,
        "ok": envelope.ok,
        "exit_code": int(envelope.exit_code),
        "data": redact_mapping(dict(envelope.data)),
    }
    _attach_optional_fields(payload, envelope, pretty=pretty)
    return payload


def _dump_minified(payload: dict[str, Any]) -> str:
    return json.dumps(payload, separators=(",", ":"), ensure_ascii=False)


def _find_largest_list_key(data: dict[str, Any]) -> tuple[str | None, int]:
    candidates = [
        (len(val), key)
        for key in _TRUNCATABLE_KEYS
        if isinstance((val := data.get(key)), list) and len(val) > 0
    ]
    if not candidates:
        return None, 0
    best_len, best_key = max(candidates)
    return best_key, best_len


def _trim_largest_list(data: dict[str, Any]) -> bool:
    best_key, best_len = _find_largest_list_key(data)
    if best_key is None:
        return False
    data[best_key] = list(data[best_key])[: best_len // 2]
    data["truncated"] = True
    return True


def _find_largest_str_key(data: dict[str, Any]) -> tuple[str | None, int]:
    candidates = [
        (len(val), key)
        for key, val in data.items()
        if isinstance(val, str) and len(val) > 64
    ]
    if not candidates:
        return None, 0
    best_len, best_key = max(candidates)
    return best_key, best_len


def _trim_largest_string(data: dict[str, Any]) -> bool:
    best_key, best_len = _find_largest_str_key(data)
    if best_key is None:
        return False
    text = str(data[best_key])
    data[best_key] = text[: max(32, best_len // 2)] + "..."
    data["truncated"] = True
    return True


def _trim_once(data: dict[str, Any]) -> bool:
    if _trim_largest_list(data):
        return True
    return _trim_largest_string(data)


def _enforce_max_bytes(payload: dict[str, Any], max_bytes: int) -> str:
    encoded = _dump_minified(payload)
    data = payload.get("data")
    if len(encoded.encode("utf-8")) <= max_bytes or not isinstance(data, dict):
        return encoded
    while len(encoded.encode("utf-8")) > max_bytes:
        if not _trim_once(data):
            payload["data"] = {"truncated": True}
            return _dump_minified(payload)
        encoded = _dump_minified(payload)
    return encoded


def _is_quiet_scalar(val: Any) -> bool:
    return isinstance(val, (bool, int, float, str)) or val is None or val == []


def _extract_quiet_scalars(data: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in data.items() if _is_quiet_scalar(v)}


def build_quiet_ok_envelope(envelope: CommandEnvelope) -> CommandEnvelope:
    """Compact a successful envelope to stay strictly <= 512 bytes when minified."""
    if not (envelope.ok and envelope.exit_code == ExitCode.OK):
        return envelope
    compact = CommandEnvelope(
        command=envelope.command,
        ok=True,
        exit_code=ExitCode.OK,
        data=_extract_quiet_scalars(envelope.data),
    )
    payload = envelope_to_dict(compact, pretty=False)
    if len(_dump_minified(payload).encode("utf-8")) <= QUIET_OK_MAX_BYTES:
        return compact
    return CommandEnvelope(
        command=envelope.command,
        ok=True,
        exit_code=ExitCode.OK,
        data={"ok": True, "truncated": True},
    )


def serialize_json(envelope: CommandEnvelope, options: GlobalOptions) -> str:
    """Serialize envelope as minified (or pretty) JSON honoring --quiet-ok and --max-bytes."""
    use_quiet = options.quiet_ok and envelope.ok
    effective = build_quiet_ok_envelope(envelope) if use_quiet else envelope
    payload = envelope_to_dict(effective, pretty=options.pretty)
    if options.pretty:
        return json.dumps(payload, indent=2, ensure_ascii=False)
    limit = QUIET_OK_MAX_BYTES if use_quiet else options.max_bytes
    return _enforce_max_bytes(payload, limit)


def _format_human_dict(val: dict[Any, Any]) -> str:
    pairs = list(val.items())[:4]
    return ", ".join(f"{k}={v}" for k, v in pairs)


def _format_human_scalar(val: Any) -> str:
    if isinstance(val, bool):
        return "yes" if val else "no"
    if isinstance(val, list):
        return f"{len(val)} item(s)"
    if isinstance(val, dict):
        return _format_human_dict(val)
    return str(val)


def _render_human_failure(envelope: CommandEnvelope) -> str:
    lines = [f"[FAIL] myapt {envelope.command} (exit {int(envelope.exit_code)})"]
    for err in envelope.errors[:4]:
        lines.append(f"  error: {redact_secrets(err)}")
    for hint in envelope.hints[:2]:
        lines.append(f"  hint: {redact_secrets(hint)}")
    return "\n".join(lines)


def render_human(envelope: CommandEnvelope, *, no_color: bool = False) -> str:
    """Render ultra-compact human-readable output (3-6 lines, 0 ANSI by default)."""
    _ = is_color_disabled(no_color)
    if not envelope.ok:
        return _render_human_failure(envelope)
    redacted = redact_mapping(envelope.data)
    lines = [f"[OK] myapt {envelope.command}"]
    for key, val in list(redacted.items())[:5]:
        lines.append(f"  {key}: {_format_human_scalar(val)}")
    return "\n".join(lines)


def format_output(envelope: CommandEnvelope, options: GlobalOptions) -> str:
    """Format command envelope according to Dual-UX options."""
    if options.json_output:
        return serialize_json(envelope, options)
    return render_human(envelope, no_color=options.no_color)
