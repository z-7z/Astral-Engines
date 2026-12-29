# Centurion v6/v6.1 offline deobfuscator + Centurion-derived test obfuscator

This repository contains an offline deobfuscator and an `obfuscate` command
that builds **synthetic Centurion-derived test packs** (`--version v1` or
`--version v6`) using the v6 `c3` factory shape recognized by this project's
deobfuscator. It is designed to exercise the paired obfuscate/deobfuscate
path; it is **not** an authentic Centurion v6/v6.1 encoder or a recreation
of Centurion's private VM. No Roblox
or executor is needed to build or statically decode the pack. Polymorphic
per-build probe suites are answered by frozen packs (live-verified once,
replayed forever).

## Layout

- `centurion-deobfuscator/` — this driver (`centurion.py`), the generic Luau
  transformer and synthetic `c3` pack builder (`obfuscator.py`), frozen packs
  (`*.json`), and `samples/` (selftest corpus).
- `centurion-deobfuscator/sandbox-copy-luraph/` — the fake Roblox/executor
  runtime the v6.1 route runs the target inside: `harness.py` (builds the
  harness, runs it under `luau`, splits the log from the trace) plus a
  self-contained `envlog.luau`. That pair is all the route needs: `envlog.luau`
  carries the Roblox/executor API inline, so no sibling modules are loaded.
  It was recovered verbatim from the checked-in `*_deobf.harness.luau`
  artifacts, and `test_sandbox_rebuilds_the_checked_in_harness_byte_for_byte`
  keeps it honest.
  - Resolution order for the runtime dir: `CENT_SANDBOX`, then this in-repo
    copy, then a sibling `../sandbox-copy-luraph/`, then the legacy absolute
    path. A different checkout of the sandbox (one that splits the API into
    `roblox_api.luau` / `datatypes.luau`) still works as long as it exports
    `P2D_CACHE`, `LAST_RAW`, `build_harness()` and `run_once()`.
- Luau binaries (`luau`, `luau-ast`, `luau-compile`): auto-found in this
  dir's `bin/` or a nearby `*/bin/`, or set `CENT_LUAU_EXE` /
  `CENT_LUAU_AST` / `CENT_LUAU_COMPILE` (the `CENT_LUAU_LUAU*` spellings
  work too). On a machine without them run `tools/build_luau.sh` — it builds
  all three from the pinned Luau release and installs them into `bin/`
  (gitignored, ~9 MB).
  - `luau-ast` is Luau's `CLI/src/Ast.cpp` JSON AST dump; it has no make
    target upstream, so the script links it by hand.
  - Missing binaries are no longer fatal at import: `selftest`,
    `fingerprint`, `probe-batch`, `live-harness` and source obfuscation are pure
    Python; without `luau-compile`, the obfuscation syntax check is reported as
    unknown. The v6-static route falls back to a binary-free span scanner (71
    of the 98 factories on `somerandomobfidk.txt`; the AST sees all 98 because it also
    catches `b,c3[3]=expr,function(Z)...` multi-assignments).

No hardcoded paths in `centurion.py`: everything resolves relative to this
file, with `CENT_SAMPLES` / `CENT_SANDBOX` / `CENT_LUAU_*` overrides. Legacy
absolute paths remain only as last-resort fallbacks. (The white-box
`*_probe.py` / `cent61_envlog_test.py` scripts are session notes and still
point at the original Windows tree — they need `harness.py` regardless.)

## Testing

```
python3 tests/run_tests.py          # 63 tests, no third-party deps
python3 tests/run_tests.py -v       # failure detail
python3 tests/run_tests.py -k pool  # filter by name
```

Binary-dependent tests SKIP themselves when `bin/` is absent, so the suite
is green on a bare checkout and fully green once the binaries are built.
It covers fingerprint routes, escape decoding (including
Luau's `\q`→`q` junk-escape rule), span harvest AST-vs-regex parity, the
v6-static end-to-end lift, live-harness/probe-batch output **syntax-checked
with `luau-compile --only-parse`**, maximal-artifact pool integrity, a replay
of every checked-in harness against its checked-in trace, the envlog sandbox
(it must regenerate a committed harness **byte-for-byte**, replay its
committed trace and raw log, and lift `centuration7th.lua` to source that
matches the committed reference lift except on `math.random`-fed lines). The
generic transformer is checked for deterministic output, conservative local
mangling, syntax validity on the reference lift, and runtime-output parity
through the generated pack. Paired round-trip tests confirm that the
marked synthetic packs — both the v1 profile and the v6 profile (seed-driven
mixed decimal/hex/junk-escape literals inside a seed-driven 31+-factory `c3`
envelope) — fingerprint to `v6-static` and recover the transformed source
through the deobfuscator; the v6 pack is additionally checked for runtime
parity under `luau`, for route-threshold margin across seeds, and for clean
execution inside the envlog sandbox (framing intact, logged `loadstring`).
The CLI contract covers bad paths and keeps default outputs off tracked files.
`test_documented_test_count_matches_the_suite` fails if the documented count
ever drifts.

## Commands

- `python centurion.py fingerprint <file>` — family + route.
- `python centurion.py deobfuscate <file> [--out-dir DIR]` — Centurion v6/v6.1 lift.
- `python centurion.py obfuscate <file> [--out-dir DIR] [--seed TEXT]
  [--version v1|v6]` — writes `<base>_obf.lua` as a synthetic
  Centurion-derived test pack. Both versions apply the generic Luau transform
  (byte-escapes string values, strips ordinary comments, and conservatively
  renames safe top-level locals), then pack that chunk behind the
  recognizable `c3[N]=function(Z)` envelope. The marked format is detected by
  this repository's `v6-static` deobfuscator and round-trips to the
  transformed source. Missing seeds are derived from input for deterministic
  output.
  - `--version v1` (default): decimal byte-escape payload and the
    25-factory compatibility envelope.
  - `--version v6`: the v1 transform plus seed-driven mixed literal
    re-encoding (decimal `\ddd` / hex `\xNN` / junk-escape `\c` choices per
    byte, all of which decode back to identical bytes through the
    deobfuscator's escape decoder), wrapped in a seed-driven envelope of 31+
    factories (payload factory at a seed-chosen `c3` slot, self/cross-chain
    and dead-arithmetic junk factories, shuffled emission order). The
    envelope clears the `v6-static` fingerprint thresholds with margin for
    every seed. The pack runs inside the envlog sandbox (payload chunk goes
    through the logged `loadstring`) and leaves the static lift fully
    functional — no plaintext of the source survives packing.

**Compatibility limit:** these synthetic profiles only borrow the factory
shape seen by the deobfuscator. They do not reproduce Centurion's private VM,
encoder, or authentic v6/v6.1 output, and they contain no anti-analysis or
dumper-evasion behavior — the v6 pack executes cooperatively in this repo's
own envlog sandbox so the paired lift stays verifiable. Execution requires a
Luau environment with `loadstring` or `load` enabled. When `luau-compile` is
available, the CLI syntax-checks both the envelope and extracted payload; it
does not execute it.
- `python centurion.py deep <file> [--out-dir DIR]` — outcome grid-search.
- `python centurion.py selftest` — fingerprint smoke test (must PASS).
- `python centurion.py live-harness <file> [--out-dir DIR] [dump] [out]` —
  protected live-dump builder. Default output is
  `<file's dir>/<base>_prot_harness.luau` (or `<DIR>/<base>_prot_harness.luau`
  with `--out-dir`); pass an explicit `out` to override the name.
- `python centurion.py probe-batch <trace> [out.lua]` — micro-probe builder.
  Emits one pcall-wrapped probe per traced engine call whose answer is not
  already frozen (`Method|argtypes` and, for short args, `Method|literal`),
  skips `Destroy`, routes callback-argument calls to a manual-review comment,
  and lists what the packs already answer. Answers drop straight into
  `callerr_rules.json` / `p2d_errors.json`.

Commands answer with JSON on stdout plus an exit code: `0` means a successful
lift or obfuscation, `2` is a usage error or unreadable input, and `3` is a
`NEEDS` result or an obfuscation syntax-check failure. A path that
does not exist — or is a directory — prints `{"verdict":"ERROR", ...}`
naming it; `--out-dir` without a value is reported the same way. Nothing in
the CLI path raises a traceback at you.

Per-run knobs (env): `CENT61_GUESS=1`, `CENT61_FIRSTTWO=1|2`,
`CENT61_TOSTRING_SWALLOW=1`, `CENT61_SORTPAIRS=1`, `CENT61_DICTPIN=N`,
`CENT61_TEMPLATE=1`, `CENT61_PRELUDE=CODE` — sandbox prelude run before the
payload; `setprop(game, 'PlaceId', N)` sets the game identity. By default
the route already retries the known games (6735572261 Pilgrammed,
13020029200 Cool Rarities — a payload whose game check fails kicks
offline, e.g. centuration6th) and keeps the best run; `CENT61_PRELUDE`
overrides that. `CFG.hwid` overrides the offline HWID stand-in;
`CFG.input_text` prefills text boxes.

## Frozen packs (live-verified, replayed offline)

- `p2d_errors.json` — Path2D out-of-bounds/cast error texts.
- `callerr_rules.json` — poisoned-call errors as `Method|sig=message`
  (Path2D, GetTextSize, 20 Camera arg-validation shapes).
- `enumprops.json` — enum-typed service props (`CharacterSoundsUseNewApi`,
  `Retargeting`) resolved to real EnumItems.
- `httpresps.json` — frozen HTTP bodies (platoboost connectivity/start,
  whitelist). Pinned to the stub identity; per-user runs re-fetch.

## Sandbox rules (will bite otherwise)

1. The top-level chunk is at Luau's 200-local limit: **no new module-level
   locals** — keep state on `CFG` fields (`CFG._epm`, `CFG._http` pattern).
2. `onCall` is at the 200-register limit: **no additions there** — route
   new behavior through `PMT.__index` branches, `methodFn`, or small
   helpers (each has its own budget). Always recompile-check with
   `luau-compile --only-parse` after editing `envlog.luau`.
3. Never log via `fmt()`/`tok()` on the hot path (it registers expressions
   and perturbs execution). `R.print`/`R.tostring` are safe.

## Trust table (what the sandbox returns)

- Live-verified: Path2D/poisoned-call errors, enum values, services,
  typeof shapes, physics reads (0 awake / 60 FPS baseplate-typical),
  product info (Pilgrammed 6735572261, Cool Rarities 13020029200),
  platoboost bodies, Camera suite texts.
- Stand-ins (documented, overridable): executor name "Potassium", HWID
  `CENTURION-OFFLINE-PROBE-HWID` (`CFG.hwid`), key-file contents, clipboard.
- Known gaps: unexecuted handler bodies stay empty (features off / no
  events offline — use live interaction or synthetic firing),
  `math.random` is **not** reproducible (Luau seeds its RNG per process, so
  random-fed literals differ between runs of the same input — that is why
  the test suite compares lifts line-by-line and whitelists those lines),
  iteration order over **userdata-keyed** tables is **not** reproducible
  (Luau hashes userdata by pointer, so `pairs` order is random per process
  — in the sandbox and the real engine alike; payloads that iterate
  instance-keyed tables can assign equivalent content to different slots
  between runs, e.g. centuration8th's lift — string-keyed iteration is
  stable), infinite loops truncate, `signal:Fire`
  runs handlers (path-parity for input-only runs; engine has no such
  method).
