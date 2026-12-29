# MoonSec

Two separate engines, kept apart because their provenance and licensing
differ:

- [v3/](v3/) — C# (.NET 9) CLI. `dis` produces text disassembly; `dev`
  produces Lua 5.1 bytecode, which needs a compatible decompiler (bundled
  unluac under `v3/deps/`) to become source. Based on
  tupsutumppu/MoonsecDeobfuscator, GPL-3.0 — see `v3/LICENSE`.
- [v2/](v2/) — Python static deobfuscator copied from
  neosnappp/moonsec-v2-deobfuscator. No recognized upstream license; read the
  provenance note in [v2/README.md](v2/README.md) and ../NOTICE before use.

```sh
# v3
cd v3 && dotnet run --project MoonsecDeobfuscator.csproj -c Release -- -dis -i input.lua -o output.txt

# v2
python3 v2/discord_adapter.py input.lua output.lua
```
