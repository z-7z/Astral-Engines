# wYnFuscate deobfuscator by axom0022

Vendored from https://github.com/axom0022/wynfuscate-deobf-byaxom
(version 1.4.1) with the owner's permission, integrated into the
ZigZag wYnFuscate button. Credit: axom0022 / Axomic.

Local changes, kept minimal:
- `wynfuscate/luaparse.py`: numeric constant folding uses a safe
  arithmetic evaluator instead of `eval`.
- Entry wrapper `../wynfuscate-axom.py` runs the lift in the isolated
  sandbox and delivers only the deobfuscated source file.

The package is pure Python standard library: no network, no
subprocess, no environment access. It never executes the sample;
all analysis is static.
