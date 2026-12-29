# Moonveil

Moonveil deobfuscation for the 1.x and 2.x families, in three parts:

- `csharp/` — our own C# engine (MIT, see [LICENSE](LICENSE)). It dumps the
  VM program by executing the input under a standalone `luau` interpreter
  with a hook on the VM entry, so only run it on samples you are prepared to
  execute in an isolated environment.
- `js/moonveil-v1/` and `js/moonveil-v2/` — our JavaScript readers (static analysis first;
  `js/moonveil-v1/luauvmp.js` never runs the input).
- `external/` — two vendored third-party analyzers kept **verbatim** with
  their licenses and credits untouched: `moonveil-2.1.0/` (MoonVeil 2.1.0
  only) and `axom-moonveil-deobfuscator/` (v1.x and 2.x). See
  [external/README.md](external/README.md) for upstream, pinned commits, and
  what each tool accepts.

`samples/` holds reference samples and `2.0.12.md` documents that build.

Credit for MoonVeil itself goes to **MooNard**. Full attribution in
[../NOTICE](../NOTICE); removing any credit or license is prohibited.
