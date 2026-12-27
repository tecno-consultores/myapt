# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Blocking mutmut mutation testing gate (MSI >= 85%) for myapt core security modules."""

from __future__ import annotations

import os
import subprocess  # nosec B404
import sys
from dataclasses import dataclass

MIN_MSI = 85.0
_UNSCORED_FAIL_TOKENS: tuple[str, ...] = (
    ": no tests",
    ": suspicious",
    ": segfault",
)


@dataclass(frozen=True)
class MutationCounts:
    """Aggregated mutation status counters parsed from mutmut output."""

    killed: int
    survived: int
    timed_out: int
    not_checked: int
    other_unkilled: int = 0

    @property
    def total(self) -> int:
        """Return total number of scored mutants including untested/suspicious/segfault."""
        return (
            self.killed
            + self.survived
            + self.timed_out
            + self.not_checked
            + self.other_unkilled
        )

    @property
    def msi(self) -> float:
        """Return mutation score indicator percentage."""
        if self.total == 0:
            return 0.0
        return (self.killed / self.total) * 100.0


def _count_status(lines: list[str], suffix: str) -> int:
    """Count result lines containing the given mutmut status token."""
    return sum(1 for line in lines if suffix in line)


def _parse_results(stdout: str) -> MutationCounts:
    """Parse mutmut results output into structured counters."""
    lines = [line.strip() for line in stdout.splitlines() if line.strip()]
    other = sum(_count_status(lines, tok) for tok in _UNSCORED_FAIL_TOKENS)
    return MutationCounts(
        killed=_count_status(lines, ": killed"),
        survived=_count_status(lines, ": survived"),
        timed_out=_count_status(lines, ": timeout"),
        not_checked=_count_status(lines, ": not checked"),
        other_unkilled=other,
    )


def _run_mutmut(mutmut_bin: str) -> tuple[int, int, str]:
    """Execute mutmut run followed by mutmut results without PYTHONPATH leakage."""
    env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    proc = subprocess.run(  # noqa: S603  # nosec B603
        [mutmut_bin, "run", "--max-children", "2"],
        env=env,
        check=False,
    )
    res = subprocess.run(  # noqa: S603  # nosec B603
        [mutmut_bin, "results", "--all", "true"],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    return proc.returncode, res.returncode, res.stdout


def _is_abnormal_exit(run_rc: int, res_rc: int) -> bool:
    return res_rc != 0 or run_rc not in (0, 2)


def _is_msi_below_gate(counts: MutationCounts) -> bool:
    return counts.msi < MIN_MSI or counts.timed_out > 0


def _gate_failed(run_rc: int, res_rc: int, counts: MutationCounts) -> str:
    if _is_abnormal_exit(run_rc, res_rc):
        return f"mutmut exited abnormally (run_rc={run_rc}, results_rc={res_rc})."
    if counts.total == 0:
        return f"mutmut produced 0 scored mutants (run_rc={run_rc})."
    if _is_msi_below_gate(counts):
        return f"MSI {counts.msi:.2f}% < {MIN_MSI:.1f}% or timeouts={counts.timed_out}"
    return ""


def main() -> int:
    """Run blocking mutmut gate and return 0 iff MSI >= MIN_MSI with 0 timeouts."""
    mutmut_bin = os.environ.get("MUTMUT_BIN", "mutmut")
    run_rc, res_rc, results_out = _run_mutmut(mutmut_bin)
    counts = _parse_results(results_out)
    print(
        f"[mutmut-gate] killed={counts.killed} survived={counts.survived} "
        f"timeout={counts.timed_out} not_checked={counts.not_checked} "
        f"other_unkilled={counts.other_unkilled} total={counts.total} "
        f"MSI={counts.msi:.2f}% (min={MIN_MSI:.1f}%)"
    )
    reason = _gate_failed(run_rc, res_rc, counts)
    if reason:
        print(f"ERROR: {reason}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
