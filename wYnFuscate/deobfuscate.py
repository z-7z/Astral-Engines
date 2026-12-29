"""Standalone entry point for the vendored axom0022 wYnFuscate deobfuscator.

Runs the static lift (owner-approved, credited to axom0022 / Axomic:
https://github.com/axom0022/wynfuscate-deobf-byaxom) into a scratch
directory and copies only the deobfuscated source to the requested
output path. Report/instruction/string side files stay in scratch.

Usage: python3 deobfuscate.py INPUT OUTPUT
"""
import shutil
import sys
import tempfile
from pathlib import Path

VENDOR = Path(__file__).resolve().parent / "axom"
sys.path.insert(0, str(VENDOR))

from wynfuscate.cli import deobfuscate  # noqa: E402


def main(argv):
    if len(argv) != 2:
        print("usage: deobfuscate.py INPUT OUTPUT", file=sys.stderr)
        return 2
    src, out = Path(argv[0]), Path(argv[1])
    with tempfile.TemporaryDirectory(prefix="wyn-axom-") as tmp:
        deobfuscate(src, Path(tmp))
        lifted = Path(tmp) / f"{src.stem}.deobf.lua"
        if not lifted.is_file() or lifted.stat().st_size == 0:
            print("AXOM_NO_LIFT", file=sys.stderr)
            return 3
        # Degenerate stub (handlers not recovered) is not a lift.
        lines = lifted.read_text(encoding="utf-8", errors="replace").splitlines()
        if len(lines) < 50:
            print("AXOM_STUB_LIFT", file=sys.stderr)
            return 3
        shutil.copyfile(lifted, out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
