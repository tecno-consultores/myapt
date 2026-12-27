# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Unit tests for errors, secret redaction, and Dual-UX reporting (REQ-003, REQ-022)."""

from __future__ import annotations

import json

from myapt.errors import ExitCode, MyAptError, redact_mapping, redact_secrets
from myapt.models import CommandEnvelope, GlobalOptions
from myapt.reporting import (
    QUIET_OK_MAX_BYTES,
    build_quiet_ok_envelope,
    envelope_to_dict,
    format_output,
    is_color_disabled,
    is_json_mode,
    render_human,
    serialize_json,
)


def test_req022_redact_secrets_urls_and_headers() -> None:
    """REQ-022: Proxy URL credentials and Authorization headers are redacted."""
    raw = (
        "Using http://proxyuser:fake-secret-val@10.0.0.5:3142 and "
        "socks5h://u:p@ssword@10.0.0.6:1080 and "
        "https://api.example.com/v1?token=dummy-tok-999&ok=1 and "
        "https://example.com/user@domain and "
        "Proxy-Authorization: Basic ZmFrZTp0b2tlbg==\n"
        "Cookie: sid=dummy-cookie-123\n"
        "Authorization: Bearer fake-bearer-token-123456"
    )
    cleaned = redact_secrets(raw)
    assert "proxyuser" not in cleaned
    assert "fake-secret-val" not in cleaned
    assert "p@ssword" not in cleaned
    assert "dummy-tok-999" not in cleaned
    assert "dummy-cookie-123" not in cleaned
    assert "ZmFrZTp0b2tlbg==" not in cleaned
    assert "fake-bearer-token-123456" not in cleaned
    assert "http://***:***@10.0.0.5:3142" in cleaned
    assert "socks5h://***:***@10.0.0.6:1080" in cleaned
    assert "https://example.com/user@domain" in cleaned
    assert "Proxy-Authorization: [REDACTED]" in cleaned
    assert "Cookie: [REDACTED]" in cleaned
    assert "Authorization: [REDACTED]" in cleaned


def test_req022_redact_mapping_and_error() -> None:
    """REQ-022: Nested dicts, lists, tuples, and MyAptError redact credentials."""
    nested = {
        "proxy": "https://svc:dummy-pass-99999@proxy.example.com:8080",
        "items": ["http://u:dummy-pw-12345678@10.1.1.2:3142", 42],
        "pair": ("Authorization: Bearer dummy-tok-99999999", True),
    }
    redacted = redact_mapping(nested)
    assert redacted["proxy"] == "https://***:***@proxy.example.com:8080"
    assert redacted["items"] == ["http://***:***@10.1.1.2:3142", 42]
    assert redacted["pair"] == ("Authorization: [REDACTED]", True)

    err = MyAptError(
        ExitCode.NETWORK_INTEGRITY_ERROR,
        "Failed via http://alice:dummy-secret-pass@10.0.0.9:3142",
        hints=("Check http://alice:dummy-secret-pass@10.0.0.9:3142",),
        data={"url": "http://alice:dummy-secret-pass@10.0.0.9:3142"},
    )
    assert "dummy-secret-pass" not in err.message
    assert "dummy-secret-pass" not in err.hints[0]
    assert "dummy-secret-pass" not in err.data["url"]


def test_req003_json_and_color_env_detection() -> None:
    """REQ-003 / REQ-001: MYAPT_JSON=1 and NO_COLOR flags are honored."""
    assert is_json_mode(True, {}) is True
    assert is_json_mode(False, {"MYAPT_JSON": "1"}) is True
    assert is_json_mode(False, {"MYAPT_JSON": "true"}) is True
    assert is_json_mode(False, {"MYAPT_JSON": "0"}) is False
    assert is_color_disabled(True, {}) is True
    assert is_color_disabled(False, {"NO_COLOR": ""}) is True
    assert is_color_disabled(False, {}) is False


def test_req003_minified_vs_pretty_savings_and_empty_omission() -> None:
    """REQ-003: Minified JSON omits empty errors/hints and is >=25% smaller than --pretty."""
    env = CommandEnvelope(
        command="context",
        ok=True,
        exit_code=ExitCode.OK,
        data={
            "distro": "ubuntu",
            "codename": "noble",
            "arch": "amd64",
            "dpkg_healthy": True,
            "active_locks": [],
            "disk_free_mb": {"root": 10000, "apt_cache": 10000},
        },
    )
    minified = serialize_json(env, GlobalOptions(json_output=True, pretty=False))
    pretty = serialize_json(env, GlobalOptions(json_output=True, pretty=True))
    parsed_min = json.loads(minified)
    parsed_pretty = json.loads(pretty)
    assert "errors" not in parsed_min
    assert "hints" not in parsed_min
    assert parsed_pretty["errors"] == []
    assert parsed_pretty["hints"] == []
    assert len(minified) <= len(pretty) * 0.75


def test_req003_quiet_ok_under_512_bytes_and_failure_preserved() -> None:
    """REQ-003: --quiet-ok emits <=512B on exit 0 and keeps diagnostics on error."""
    big_ok = CommandEnvelope(
        command="install",
        ok=True,
        exit_code=ExitCode.OK,
        data={
            "installed": 14,
            "upgraded": 0,
            "removed": 0,
            "download_bytes": 6842110,
            "services_to_restart": [],
            "packages": [f"pkg-{i}" for i in range(100)],
        },
    )
    out = serialize_json(big_ok, GlobalOptions(json_output=True, quiet_ok=True))
    assert len(out.encode("utf-8")) <= QUIET_OK_MAX_BYTES
    parsed = json.loads(out)
    assert parsed["data"]["installed"] == 14
    assert "packages" not in parsed["data"]

    huge_scalar_ok = CommandEnvelope(
        command="install",
        ok=True,
        exit_code=ExitCode.OK,
        data={"huge": "x" * 700},
    )
    compact = build_quiet_ok_envelope(huge_scalar_ok)
    assert compact.data == {"ok": True, "truncated": True}

    failure = CommandEnvelope(
        command="install",
        ok=False,
        exit_code=ExitCode.GENERIC_ERROR,
        data={"stage": "dpkg"},
        errors=("dpkg: error processing package nginx",),
        hints=("Run myapt fix --json",),
    )
    assert build_quiet_ok_envelope(failure) == failure
    fail_json = json.loads(
        serialize_json(failure, GlobalOptions(json_output=True, quiet_ok=True))
    )
    assert fail_json["errors"] == ["dpkg: error processing package nginx"]


def test_req003_max_bytes_truncation_lists_strings_and_fallback() -> None:
    """REQ-003: --max-bytes caps JSON payload via list trim, string trim, and fallback."""
    env_list = CommandEnvelope(
        command="search",
        ok=True,
        exit_code=ExitCode.OK,
        data={"items": [{"name": f"pkg-{i}", "summary": "desc"} for i in range(60)]},
    )
    out_list = serialize_json(env_list, GlobalOptions(json_output=True, max_bytes=300))
    assert len(out_list.encode("utf-8")) <= 300
    assert json.loads(out_list)["data"]["truncated"] is True

    env_str = CommandEnvelope(
        command="doctor",
        ok=True,
        exit_code=ExitCode.OK,
        data={"detail": "A" * 500},
    )
    out_str = serialize_json(env_str, GlobalOptions(json_output=True, max_bytes=200))
    assert len(out_str.encode("utf-8")) <= 200
    assert json.loads(out_str)["data"]["truncated"] is True

    env_untrim = CommandEnvelope(
        command="context",
        ok=True,
        exit_code=ExitCode.OK,
        data={f"k{i}": i for i in range(40)},
    )
    out_tiny = serialize_json(
        env_untrim, GlobalOptions(json_output=True, max_bytes=120)
    )
    assert json.loads(out_tiny)["data"] == {"truncated": True}

    # E-09: Long errors[] and hints[] are also trimmed to stay within max_bytes
    big_err_env = CommandEnvelope(
        command="upgrade",
        ok=False,
        exit_code=ExitCode.GUARDRAIL_BLOCKED,
        data={"guardrail": "unexpected_removals"},
        errors=("Operation would remove 300 packages: " + ("pkg-name, " * 60),),
        hints=("Hint one " + ("H" * 120), "Hint two"),
    )
    capped_err = serialize_json(
        big_err_env, GlobalOptions(json_output=True, max_bytes=260)
    )
    assert len(capped_err.encode("utf-8")) <= 260
    assert json.loads(capped_err)["ok"] is False

    # C-14: --quiet-ok + --pretty stays <= 512 bytes
    qp = serialize_json(
        CommandEnvelope(
            command="install",
            ok=True,
            exit_code=ExitCode.OK,
            data={"installed": 3, "note": "x" * 350},
        ),
        GlobalOptions(json_output=True, quiet_ok=True, pretty=True),
    )
    assert len(qp.encode("utf-8")) <= QUIET_OK_MAX_BYTES


def test_req003_human_ultra_compact_and_format_dispatch() -> None:
    """REQ-003: Default human output is compact, redacted, and free of ANSI codes."""
    ok_env = CommandEnvelope(
        command="context",
        ok=True,
        exit_code=ExitCode.OK,
        data={
            "distro": "debian",
            "healthy": True,
            "reboot": False,
            "locks": [],
            "disk": {"root": 1000, "apt": 500},
        },
    )
    human = render_human(ok_env, no_color=True)
    assert "\x1b[" not in human
    assert "[OK] myapt context" in human
    assert "healthy: yes" in human
    assert "reboot: no" in human
    assert "locks: 0 item(s)" in human
    assert len(human.splitlines()) <= 6

    fail_env = CommandEnvelope(
        command="upgrade",
        ok=False,
        exit_code=ExitCode.GUARDRAIL_BLOCKED,
        errors=("Blocked via http://u:dummy-pass-123456@10.0.0.2:3142",),
        hints=("Use hostgrid-mcp",),
    )
    fail_human = format_output(fail_env, GlobalOptions(json_output=False))
    assert "[FAIL] myapt upgrade (exit 6)" in fail_human
    assert "dummy-pass-123456" not in fail_human
    assert "hint: Use hostgrid-mcp" in fail_human

    as_json = format_output(ok_env, GlobalOptions(json_output=True))
    assert json.loads(as_json)["schema_version"] == "1.0"
    assert envelope_to_dict(fail_env)["exit_code"] == 6
