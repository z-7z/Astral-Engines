# Rbx Lol deobfuscator

Arena Deobfuscations' own deobfuscator for rbx.lol-protected Lua/Luau
scripts. Pure Python 3 standard library; the sample is interpreted
symbolically inside a small Lua 5.1/Luau interpreter written in Python —
it is never run in a real executor.

MIT licensed; full text in `LICENSE`. Removing the copyright notice or
the Arena Deobfuscation output header credit is prohibited under the
root LICENSE strict-rights terms.

## Usage

```sh
python3 RbxLol/deobfuscate.py input.lua              # writes input_deobfuscated.lua
python3 RbxLol/deobfuscate.py input.lua -o out.lua   # custom output path
python3 RbxLol/deobfuscate.py input.lua --verbose    # progress on stderr
```

## How it works

1. Loads the protected script in the Python Lua interpreter
   (`luai.py` / `luaparse.py`) with Roblox global stubs (`stubs.py`).
2. Locates the VM interpreter variants and runs each instruction
   symbolically (`vmsem.py`) to recover every opcode's semantics.
3. Builds register-level IR (`ir.py`), basic blocks (`cfg.py`), and
   SSA-like variable webs with constant/alias propagation (`flow.py`).
4. Recovers control flow (`structure.py`) and cleans the AST
   (`fold.py`, `lift.py`): anti-tamper junk removal, and/or and loop/if
   reconstruction, local declaration and naming (`semantic.py`).

The optional semantic rename pass uses a sibling `Renamer/` package from
the internal tree; standalone, it is skipped automatically (or pass
`--no-rename`) and the decompiler output is delivered unchanged.

## Tests

```sh
cd RbxLol && python3 -m unittest test_branding test_regressions
```

## Notes

- Only rbx.lol VM scripts are supported; anything else is refused with
  a clear error rather than guessed at.
- Recovered output is not guaranteed equivalent to the original source.
