#!/usr/bin/env python3
"""Create compact summary JSON files from `yar2sig fidelity --format json` reports.

The published benchmark page loads the compact summaries; the full reports
(including per-rule detail and the long approximated-condition map) stay
available for download. Usage:

    python3 scripts/benchmark-summary.py docs/benchmarks
"""

from __future__ import annotations

import json
import sys
from pathlib import Path


def main() -> int:
    directory = Path(sys.argv[1] if len(sys.argv) > 1 else "docs/benchmarks")
    if not directory.is_dir():
        print(f"Not a directory: {directory}", file=sys.stderr)
        return 1
    for path in sorted(directory.glob("*.json")):
        if path.name.endswith("-summary.json"):
            continue
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as error:
            print(f"{path}: {error}", file=sys.stderr)
            return 1
        data.pop("rules", None)
        conditions = data.get("conditions")
        if isinstance(conditions, dict):
            conditions.pop("approximated", None)
        output = path.with_name(f"{path.stem}-summary.json")
        output.write_text(json.dumps(data, separators=(",", ":")) + "\n", encoding="utf-8")
        print(f"{output}: {output.stat().st_size} bytes")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
