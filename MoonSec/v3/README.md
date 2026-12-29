# MoonSec V3

The independent MoonSec V3 tool provides a CLI. `dis` produces text disassembly, not Lua source; `dev` produces Lua 5.1 bytecode, which needs a compatible decompiler before it can become source. Support depends on the input variant, and inferred output is not guaranteed equivalent to the original.

## CLI

Requires .NET 9 SDK. From this directory (`MoonSec/v3/`):

```sh
dotnet build MoonsecDeobfuscator.csproj -c Release
dotnet run --project MoonsecDeobfuscator.csproj -c Release -- -dis -i input.lua -o output.txt
```

## Source and license

MoonSec V3 is based on [tupsutumppu/MoonsecDeobfuscator](https://github.com/tupsutumppu/MoonsecDeobfuscator); see [LICENSE](LICENSE) for GPL v3. The V2 copy has separate provenance and licensing conditions.
