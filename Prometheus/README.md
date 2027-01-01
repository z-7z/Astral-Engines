# Prometheus Deobfuscator

Static deobfuscator for Prometheus-obfuscated Lua/Luau scripts, including
the WeAreDevs fork (same Prometheus family), Weak/Strong presets, and
Prometheus-Rust. Input envelopes are normalized first (BOM, shebang, code
fences, and preamble text), so bannerless samples are detected
structurally. Unsupported or unrecoverable input is refused or delivered
as a labelled partial, never guessed at.

This engine incorporates and adapts the static Prometheus deobfuscator by
LeakD from
[`prostone4/Prometheus-Deobfuscator`](https://github.com/prostone4/Prometheus-Deobfuscator)
(upstream revision `dbcc0a2a27b5a6bdd0385d8966b74f55eaf4f313`, MIT).
Local compatibility, safety, envelope-normalization, and VM-lifting
changes are maintained here. Full attribution is in
[`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md); the license for this
copy is in [`LICENSE`](LICENSE). Removing or altering any credit or
license notice is prohibited — see the repository root LICENSE/NOTICE.

## Usage

Requires Node.js 18+.

```bash
node bin/pdeobf.js script.lua
node bin/pdeobf.js script.lua -o out.lua
```

## Tests

```bash
node --test test/*.test.js
```
