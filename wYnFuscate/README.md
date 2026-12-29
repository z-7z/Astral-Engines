# wYnFuscate deobfuscation engines

Static (never-executing) tools for wYnFuscate-protected Lua/Luau scripts.
Pure Python 3 standard library for the Python parts; Node.js for the
static JS engine. No network access is used by any of them.

## Credit and rights — read first

- **`axom/`** is the wYnFuscate deobfuscator by **axom0022 (Axomic)**,
  vendored from https://github.com/axom0022/wynfuscate-deobf-byaxom
  (version 1.4.1) with the author's permission to integrate it into this
  project. Full credit belongs to axom0022 / Axomic. The upstream
  repository carries no recognized license; that permission is specific
  to this project and is not a general upstream license. See
  `axom/README.md` for the exact provenance and the minimal local changes.
  Removing this credit is prohibited — see the root LICENSE and NOTICE.
- **`constant-dumper/`** and **`static/`** are Arena Deobfuscations' own
  engines, MIT licensed (`constant-dumper/LICENSE`, `static/LICENSE`).
  The static engine's container-format facts were cross-checked against
  the Apache-2.0 Melodieshusband/Wynfuscate-deobf tool (attribution:
  Meloten); the implementation is original, as its header states.
- **Credit** also goes to **Mrd.dev** and **Hash.lua** for wYnFuscate,
  recorded here at the repository owner's direction. Removing this
  credit is prohibited — see the root LICENSE and NOTICE.

## Usage

Full lift (axom engine):

```sh
python3 wYnFuscate/deobfuscate.py input.lua output.lua
```

Constant-pool dump only (own engine, constants are not a full decode):

```sh
cd wYnFuscate/constant-dumper
python3 -m wYnFuscate_Constant_Dumper ../../input.lua
```

Static partial analysis (own JS engine, labelled partial):

```js
const { runWynFuscateStatic } = require("./wYnFuscate/static/wynfuscate-static.js");
```

## Notes

- Support depends on the wYnFuscate variant/version of the input;
  unsupported variants are refused or labelled partial rather than
  guessed at. A constants dump is never a full deobfuscation.
- The sample is never executed by any engine here.
