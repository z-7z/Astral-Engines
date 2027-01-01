# Astral Engines

Ready-to-use Lua/Luau deobfuscation engines from **Astral / Arena
Deobfuscations**, organized by engine and version. Each engine runs standalone
from its own directory — see its README for requirements and usage.

> **Rights are strict.** Every copyright notice, license, and credit in this
> repository must stay exactly as published. Removing or altering them is
> prohibited and will be pursued, including via DMCA. See [LICENSE](LICENSE)
> and [NOTICE](NOTICE) before using or redistributing anything here.

## Community

Join the Astral Discord server for support, updates, and new engine releases:

**https://dsc.gg/astral-logger**

## Engines

| Engine | Versions | Language | License | Directory |
| --- | --- | --- | --- | --- |
| MoonSec | v3, v2 | C# (.NET 9) / Python | GPL-3.0 (v3); v2 provenance in NOTICE | [MoonSec/](MoonSec/) |
| Moonveil | 1.x, 2.x (incl. 2.1.0) | C# / JavaScript / Python | MIT (own + vendored) | [Moonveil/](Moonveil/) |
| Ironveil | v1 | JavaScript (Node.js) | MIT | [Ironveil/](Ironveil/) |
| wYnFuscate | axom lift 1.4.1 + own constant dumper/static; credit Mrd.dev and Hash.lua | Python / JavaScript | axom provenance in NOTICE; own parts MIT | [wYnFuscate/](wYnFuscate/) |
| Centurion | v6/v6.1 static lift — **incomplete, partial only** | Python | provenance in NOTICE | [Centurion/](Centurion/) |
| Rbx Lol | VM decompiler | Python | MIT | [RbxLol/](RbxLol/) |
| Luraph | v14.7 | Python / Luau harness | larpcorrupt provenance in NOTICE; own static tools MIT | [Luraph/v14.7/](Luraph/v14.7/) |
| Luraph | v15.2 (also v15/v15.0/v15.1) — **partial lift, completeness not established** | Node.js / Python / Luau harness | MIT (caomod2077, via ServerDeadd fork) | [Luraph/v15.2/](Luraph/v15.2/) |
| Eatfuscator | static inspection/recovery | Python | own tools; upstream AGPL-3.0 text kept verbatim | [Eatfuscator/](Eatfuscator/) |
| ExFuscator | static VM decode / partial lift | Python | MIT | [ExFuscator/](ExFuscator/) |
| Prometheus | Weak/Strong, WeAreDevs fork, Prometheus-Rust | JavaScript (Node.js) | MIT (own + LeakD upstream, see NOTICE) | [Prometheus/](Prometheus/) |

## Quick start

MoonSec v3 (disassembly / bytecode):

```sh
cd MoonSec/v3
dotnet build MoonsecDeobfuscator.csproj -c Release
dotnet run --project MoonsecDeobfuscator.csproj -c Release -- -dis -i input.lua -o output.txt
```

MoonSec v2:

```sh
python3 MoonSec/v2/discord_adapter.py input.lua output.lua
```

Ironveil:

```sh
node Ironveil/deobfuscator/index.js input.lua output.lua
```

Moonveil: see [Moonveil/README.md](Moonveil/README.md) — the C# engine, the
JS readers, and the vendored analyzers each document their own entry point.

wYnFuscate (axom lift; credit axom0022 / Axomic, Mrd.dev, and Hash.lua):

```sh
python3 wYnFuscate/deobfuscate.py input.lua output.lua
```

Centurion (**incomplete** — static lift/cleaner only, payload recovery
currently 0%, results are labelled partials, never full source):

```sh
python3 Centurion/centurion.py deobfuscate input.lua --out-dir out/
```

Rbx Lol:

```sh
python3 RbxLol/deobfuscate.py input.lua -o output.lua
```

Luraph v14.7 (sandbox required — see its README):

```sh
cd Luraph/v14.7/engine && python3 cli.py --engine 14.7 input.lua -o output.lua
```

Luraph v15.2 (**partial lift** — large structured recovery on real
samples, completeness not established, no percentage claimed; sandbox
required, Luau binaries not bundled — see its README):

```sh
cd Luraph/v15.2 && node deob.js --detect input.lua
node deob.js input.lua -o output.lua
```

Eatfuscator (static, executes nothing):

```sh
python3 Eatfuscator/inspect_eat.py suspicious.lua
python3 Eatfuscator/inner_image.py suspicious.lua --structure
```

ExFuscator (labelled partial lift):

```sh
pip install -r ExFuscator/requirements.txt
python3 ExFuscator/exfuscator.py input.lua -o output.lua
```

Prometheus (incl. WeAreDevs fork and Prometheus-Rust; credit LeakD):

```sh
node Prometheus/bin/pdeobf.js input.lua -o output.lua
```

## Notes

- Support depends on the input variant; unsupported variants are refused or
  labelled rather than guessed at. Recovered output is not guaranteed
  equivalent to the original source.
- These are the public engines. The Astral Logger and current Astral
  obfuscator are not published here.
- Full attribution for every upstream project is in [NOTICE](NOTICE); each
  engine directory keeps its original license text verbatim.
