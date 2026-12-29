# ExFuscator

Arena Deobfuscations' own ExFuscator analysis engine: static VM decoding,
partial lifting, and source reconstruction for ExFuscator-protected Lua.
Output is a labelled partial lift / reading aid — never represented as
original source or verified equivalent. The full original documentation is
kept verbatim in [README-original.md](README-original.md).

> **Rights are strict.** Every copyright notice, license, and credit here
> must stay exactly as published. Removing or altering them is prohibited
> and will be pursued, including via DMCA. See the repository
> [LICENSE](../LICENSE) and [NOTICE](../NOTICE).

## Usage

```sh
pip install -r ExFuscator/requirements.txt
python3 ExFuscator/exfuscator.py input.lua -o output.lua
python3 ExFuscator/decompile.py --help
```

`deps/lua_parse.py` is the project's own Lua parsing helper the engine can
use as an optional accelerator; `luaparser` (see requirements.txt) remains
the authoritative parser. Test suites, examples, and sample fixtures from
the internal tree are not published here.
