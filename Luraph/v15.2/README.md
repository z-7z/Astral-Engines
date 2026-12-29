# Luraph v15.2 Deobfuscator

Analysis/devirtualization engine for scripts protected with **Luraph
v15 / v15.0 / v15.1 / v15.2**, as used by the Astral / Arena
Deobfuscations bot for the v15.2 route.

## Recovery level — read this first

This engine produces a **partial lift / inspection candidate**, not
guaranteed original source. On real v15.2 samples it recovers large
structured portions of the program, but completeness is **not
established**: unsupported layouts, game-locked scripts, timeouts, and
anti-tamper paths can leave parts unrecovered or stop the lift early.
No recovery percentage is claimed — there is no original to measure
against. Treat the output as analysis material, review it before use,
and never assume it is equivalent to the original script.

## Credit and rights

- Original engine: **caomod2077** —
  [caomod2077/Deobfuscator-Luraph-V15](https://github.com/caomod2077/Deobfuscator-Luraph-V15),
  MIT License, Copyright (c) 2026 caomod2077. Full license text in
  [LICENSE](LICENSE), kept verbatim.
- Vendored via the fork
  [ServerDeadd/Luraph-v15.1-Deobfuscator](https://github.com/ServerDeadd/Luraph-v15.1-Deobfuscator),
  upstream commit `337d9563202559c092a7a9618c4ac284aceae385`.
  Provenance note kept verbatim in [README.vendor.md](README.vendor.md).
- Removing or altering any credit, copyright, or license notice is
  prohibited — see the repository [LICENSE](../../LICENSE) and
  [NOTICE](../../NOTICE). Rights are strict and enforced, including
  via DMCA.

## Requirements

- Node.js 18+
- Python 3.10+ (PyPy optional, faster lifting stage)
- Luau binaries `luau` and `luau-ast` in `bin/` — **not bundled in
  this repository** (build provenance not independently verified).
  Build them from [luau-lang/luau](https://github.com/luau-lang/luau)
  or place official release binaries in `bin/` yourself.
  Note: on Windows the harness may try to download the official Luau
  release automatically if `bin/` is empty — pre-place the binaries
  if you do not want that.

No `npm install` or `pip install` is needed. Full setup guide:
[SETUP.md](SETUP.md). Internals: [TECHNICAL.md](TECHNICAL.md).

## Usage

Run it **only inside a sandbox / isolated environment**. The engine
executes the protected script under an instrumented Luau harness;
never run untrusted samples on a machine you care about.

```sh
cd Luraph/v15.2

# Detect only (executes nothing):
node deob.js --detect input.lua

# Deobfuscate (sandbox required):
node deob.js input.lua -o output.lua
```

Useful flags: `--timeout <s>`, `--budget <s>`, `--strings`,
`--no-devirt`, `--debug`. See `node deob.js --help`-style usage in
[SETUP.md](SETUP.md).

## Layout

- `deob.js` — CLI entry point
- `src/` — detection, driver, harness, VM mapping (Node.js)
- `core/` — devirtualization/lifting pipeline (Python)
- `runtime/` — instrumented Luau environment (`envlog.luau`, Roblox
  API surface, datatypes)
- `tests/`, `tools/` — upstream tests and helpers (sample fixtures
  are not bundled)
- `LICENSE`, `README.vendor.md`, `SETUP.md`, `TECHNICAL.md` —
  upstream license and docs, verbatim
