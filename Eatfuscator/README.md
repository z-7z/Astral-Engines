# Eatfuscator

Static inspection and recovery tools for Eatfuscator-protected Lua, written
by Arena Deobfuscations. Nothing here executes submitted Lua, loaders, or
output. The full original documentation is kept verbatim in
[README-original.md](README-original.md).

> **Rights are strict.** Every copyright notice, license, and credit here
> must stay exactly as published. Removing or altering them is prohibited
> and will be pursued, including via DMCA. See the repository
> [LICENSE](../LICENSE) and [NOTICE](../NOTICE). The upstream Eatfuscator
> project's AGPL-3.0 license text is kept verbatim in
> [UPSTREAM-LICENSE.txt](UPSTREAM-LICENSE.txt); the format studied is from
> [tienxida112-blip/Eatfuscator](https://github.com/tienxida112-blip/Eatfuscator).

## Usage

```sh
# Outer-envelope inspection (extracts the loader bytes; do not run them)
python3 Eatfuscator/inspect_eat.py suspicious.lua

# Sealed VM image structure and constants (no execution)
python3 Eatfuscator/inner_image.py suspicious.lua --structure
python3 Eatfuscator/inner_image.py suspicious.lua --constants --search-seeds 1048576
```

These are inspection tools, not a guaranteed deobfuscator: unsupported
versions and layouts are refused or labelled rather than guessed at, and
recovered candidates are not proven equivalent to the original source.
Upstream sample fixtures and reference sources are not published here.
