# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Blocking mutmut mutation testing gate (MSI >= 85%) for myapt core security modules."""

from __future__ import annotations

import os
import resource
import subprocess  # nosec B404
import sys
from dataclasses import dataclass

MIN_MSI = 85.0
_EXPLICIT_BUCKETS: frozenset[str] = frozenset({"killed", "survived", "timeout"})


@dataclass(frozen=True)
class MutationCounts:
    """Aggregated mutation status counters parsed from mutmut output."""

    killed: int
    survived: int
    timed_out: int
    unverified: int = 0

    @property
    def total(self) -> int:
        """Return total number of mutants including all unverified statuses."""
        return self.killed + self.survived + self.timed_out + self.unverified

    @property
    def msi(self) -> float:
        """Return mutation score indicator percentage."""
        if self.total == 0:
            return 0.0
        return (self.killed / self.total) * 100.0


def _classify_status(line: str) -> str | None:
    """Extract normalized mutmut status bucket from a single result line."""
    if ": " not in line:
        return None
    _, raw_status = line.rsplit(": ", 1)
    status = raw_status.strip().lower()
    if status in _EXPLICIT_BUCKETS:
        return status
    return "unverified"


def _parse_results(stdout: str) -> MutationCounts:
    """Parse mutmut results output into structured counters."""
    buckets = {"killed": 0, "survived": 0, "timeout": 0, "unverified": 0}
    for raw_line in stdout.splitlines():
        bucket = _classify_status(raw_line.strip())
        if bucket is not None:
            buckets[bucket] += 1
    return MutationCounts(
        killed=buckets["killed"],
        survived=buckets["survived"],
        timed_out=buckets["timeout"],
        unverified=buckets["unverified"],
    )


def _disable_core_dumps() -> None:
    """Prevent timeout/crash mutants from dumping large core files into tmpfs."""
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))


def _run_mutmut(mutmut_bin: str) -> tuple[int, int, str, str]:
    """Execute mutmut run followed by mutmut results without PYTHONPATH leakage."""
    _disable_core_dumps()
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
    return proc.returncode, res.returncode, res.stdout, res.stderr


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
    run_rc, res_rc, results_out, results_err = _run_mutmut(mutmut_bin)
    if res_rc != 0 and results_err.strip():
        print(f"[mutmut-results-stderr] {results_err.strip()}", file=sys.stderr)
    counts = _parse_results(results_out)
    print(
        f"[mutmut-gate] killed={counts.killed} survived={counts.survived} "
        f"timeout={counts.timed_out} unverified={counts.unverified} "
        f"total={counts.total} MSI={counts.msi:.2f}% (min={MIN_MSI:.1f}%)"
    )
    reason = _gate_failed(run_rc, res_rc, counts)
    if reason:
        print(f"ERROR: {reason}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
