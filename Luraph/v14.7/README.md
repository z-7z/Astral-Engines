# Luraph v14.7

Deobfuscation engine for Luraph Obfuscator **v14.7** protected files, as used
by Arena Deobfuscations, plus the project's own static analysis tools.
Results are experimental and are never represented as exact source recovery.

> **Rights are strict.** Every copyright notice, license, and credit here
> must stay exactly as published. Removing or altering them is prohibited
> and will be pursued, including via DMCA. See the repository
> [LICENSE](../../LICENSE) and [NOTICE](../../NOTICE).

## Layout

- `engine/` — the v14.7 frontend/lifter and the shared modules it imports,
  from the larpcorrupt project (see [UPSTREAM.md](UPSTREAM.md) for
  attribution, commit pin, and permission context — kept verbatim).
- `static/` — Arena Deobfuscations' own static tools (MIT):
  `unpack_147.py` (envelope inspection report, executes nothing),
  `inline_vm_147.py` (VM-layer inliner for selected loader shapes),
  `dump_147_constants.py` (constant-pool dump).

Only v14.7 is published here. No v14.8/v14.9/v15 engines, no Astral Logger,
and no current Astral obfuscator are included.

## Usage

The engine harness executes the protected file inside an instrumented Luau
interpreter. **Run it only in an OS sandbox you control** (the bot runs it
through a strict Landlock/seccomp launcher with no unconfined fallback).
You need Luau binaries (`luau`, `luau-ast`) available; they are not bundled
here because their build provenance is not independently verified.

```sh
cd Luraph/v14.7/engine
python3 cli.py --engine 14.7 input.lua -o output.lua
```

Static inspection without executing anything:

```sh
python3 Luraph/v14.7/static/unpack_147.py input.lua
```
