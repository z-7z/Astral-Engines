# Centurion deobfuscator — INCOMPLETE / partial

> **This engine is not complete.** It is a static lift / cleaner only.
> Current payload recovery on real Centurion-protected samples is **0%**:
> the protected payload is not recovered, and every result must be
> treated as a labelled partial (scaffold, shape-named handlers, and
> cleaned structure — not the original source). Do not present its
> output as a full deobfuscation.

Offline tooling for Centurion v6/v6.1-shaped packs, from the Centurion
project by **Mova-Ult**, integrated into Arena Deobfuscations with the
project owner's direction. Credit for Centurion itself belongs to
Mova-Ult. No upstream license file was present in the source tree; the
root LICENSE strict-rights terms and NOTICE provenance apply, and no
additional rights are granted beyond what the owner granted.

## What is included

- `centurion.py` — driver: `fingerprint`, `deobfuscate` (static lift),
  `deep`, `selftest`, plus synthetic test-pack building.
- `obfuscator.py` — generic Luau transformer and **synthetic**
  Centurion-derived test-pack builder. It is not an authentic Centurion
  encoder and does not reproduce Centurion's private VM.
- Frozen answer packs (`*.json`) used by the offline routes.
- `tools/build_luau.sh` — builds the optional Luau binaries.
- `README-original.md` — the original project README, verbatim. It
  describes the full internal tree (samples, harness artifacts, envlog
  sandbox); those parts are **not** published here, so routes that need
  them report a NEEDS verdict naming the missing piece instead of
  crashing. The only local change to the code in this copy is removal of
  legacy personal absolute paths from `centurion.py`.

## Usage

```sh
python3 Centurion/centurion.py fingerprint input.lua
python3 Centurion/centurion.py deobfuscate input.lua --out-dir out/
python3 Centurion/centurion.py selftest
```

Pure Python 3 for the static routes; Luau binaries are optional and
only widen the v6-static span harvest. Every command answers with JSON
and an exit code (0 = lift/pack produced, 2 = usage/unreadable input,
3 = NEEDS or syntax failure).

## Status, honestly

- Static lift/cleaner: scaffold and handler shapes recovered, payload
  **0%** on real samples so far — partial, always labelled.
- Full recovery would need the encoder-side source; that work is not in
  this repository and is not claimed here.
