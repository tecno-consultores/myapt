# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Module entrypoint for `python3 -m myapt`."""

from __future__ import annotations

import sys

from myapt.cli import main

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
