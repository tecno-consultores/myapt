# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Unit tests for `myapt agent-init` snippet generation, check, and idempotent write (REQ-020)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from myapt.agent_init import (
    MARKER_END,
    MARKER_START,
    MAX_SNIPPET_BYTES,
    check_agent_file,
    render_agent_snippet,
    run_agent_init,
    write_agent_snippet,
)
from myapt.cli import main
from myapt.errors import ExitCode, MyAptError


@pytest.mark.parametrize("fmt", ["agents-md", "claude", "cursor"])
def test_req020_render_all_formats_under_2kb(fmt: str) -> None:
    """REQ-020: Every agent-init format renders <= 2048 bytes with start/end markers."""
    snippet = render_agent_snippet(fmt)
    assert len(snippet.encode("utf-8")) <= MAX_SNIPPET_BYTES
    assert MARKER_START in snippet
    assert MARKER_END in snippet
    assert "MYAPT_READ_ONLY=1" in snippet

    with pytest.raises(MyAptError) as exc:
        render_agent_snippet("unknown-format")
    assert exc.value.exit_code == ExitCode.USAGE_ERROR


def test_req020_check_and_idempotent_write_and_readonly_guard(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """REQ-020: --check returns 5/0, --write is idempotent, refuses symlinks, and obeys READ_ONLY."""
    target = tmp_path / "AGENTS.md"
    assert check_agent_file(target) is False
    data_miss, code_miss = run_agent_init(
        "agents-md", check=True, write_path=str(target)
    )
    assert code_miss == ExitCode.PARTIAL_OR_MISSING
    assert data_miss["present"] is False

    # Dry-run write leaves file untouched
    dry = write_agent_snippet(target, "agents-md", dry_run=True)
    assert dry["dry_run"] is True
    assert not target.exists()

    # Initial write + existing user content preserved
    target.write_text("# Existing Repo Guide\n", encoding="utf-8")
    first = write_agent_snippet(target, "agents-md")
    assert first["updated"] is True
    assert "# Existing Repo Guide" in target.read_text(encoding="utf-8")
    assert check_agent_file(target) is True

    # Second write is idempotent (updated=False)
    second = write_agent_snippet(target, "agents-md")
    assert second["updated"] is False

    # Updating stale marker block replaces in-place without duplication
    stale = f"# Title\n\n{MARKER_START}\nold rules\n{MARKER_END}\n\n# Footer\n"
    target.write_text(stale, encoding="utf-8")
    third = write_agent_snippet(target, "claude")
    assert third["updated"] is True
    final_text = target.read_text(encoding="utf-8")
    assert final_text.count(MARKER_START) == 1
    assert "# Footer" in final_text
    assert "old rules" not in final_text

    # Symlink rejected
    sym = tmp_path / "sym.md"
    sym.symlink_to(target)
    assert check_agent_file(sym) is False
    with pytest.raises(MyAptError) as exc_sym:
        write_agent_snippet(sym)
    assert exc_sym.value.exit_code == ExitCode.USAGE_ERROR

    # E-32: Existing file ending with '\n\n' separates cleanly & preserves 0600 permissions
    sec_target = tmp_path / "SECRET_AGENTS.md"
    sec_target.write_text("# Private\n\n", encoding="utf-8")
    sec_target.chmod(0o600)
    write_agent_snippet(sec_target, "agents-md")
    sec_text = sec_target.read_text(encoding="utf-8")
    assert "# Private\n\n<!-- MYAPT_AGENT_GUIDE_START -->" in sec_text
    assert (sec_target.stat().st_mode & 0o777) == 0o600

    # BUG-08: Non-UTF-8 file and directory target raise MyAptError (USAGE_ERROR)
    bad_utf = tmp_path / "bad.md"
    bad_utf.write_bytes(b"\xff\xfe\x00")
    with pytest.raises(MyAptError) as exc_utf:
        write_agent_snippet(bad_utf)
    assert exc_utf.value.exit_code == ExitCode.USAGE_ERROR

    with pytest.raises(MyAptError) as exc_dir:
        write_agent_snippet(tmp_path)
    assert exc_dir.value.exit_code == ExitCode.USAGE_ERROR

    # BUG-17: --check validates --format
    with pytest.raises(MyAptError) as exc_fmt:
        run_agent_init("bad-fmt", check=True, write_path=str(target))
    assert exc_fmt.value.exit_code == ExitCode.USAGE_ERROR

    # Hermetic CLI emit, --check (0), and MYAPT_READ_ONLY=1 blocking --write (exit 6)
    cfg = tmp_path / "cfg.toml"
    cfg.write_text("[defaults]\nmax_bytes = 4096\n", encoding="utf-8")
    cfg.chmod(0o644)
    assert main(["--config", str(cfg), "agent-init", "--json"], env={}) == 0
    assert json.loads(capsys.readouterr().out)["data"]["bytes"] <= MAX_SNIPPET_BYTES

    assert (
        main(
            [
                "--config",
                str(cfg),
                "agent-init",
                "--check",
                "--write",
                str(target),
                "--json",
            ],
            env={},
        )
        == 0
    )
    assert json.loads(capsys.readouterr().out)["data"]["present"] is True

    rc_ro = main(
        ["--config", str(cfg), "agent-init", "--write", str(target), "--json"],
        env={"MYAPT_READ_ONLY": "1"},
    )
    assert rc_ro == ExitCode.GUARDRAIL_BLOCKED
    assert json.loads(capsys.readouterr().out)["data"]["guardrail"] == "read_only"
