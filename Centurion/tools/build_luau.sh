#!/usr/bin/env bash
# Build the three luau binaries this tool needs and install them into ./bin.
#
#   tools/build_luau.sh              # pinned Luau release
#   LUAU_TAG=0.740 tools/build_luau.sh
#   KEEP_SOURCES=1 tools/build_luau.sh
#
# `luau` and `luau-compile` come from Luau's own Makefile. `luau-ast` (the
# JSON AST dump that harvest_table_spans_ast consumes) ships in the Luau tree
# as CLI/src/Ast.cpp but has no make target, so it is linked by hand here.
#
# Needs: bash, curl (or git), make, g++ (C++17), ~1.5 GB free for the build.
set -euo pipefail

LUAU_TAG="${LUAU_TAG:-0.741}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SRC_DIR="${SRC_DIR:-${TMPDIR:-/tmp}/luau-${LUAU_TAG}}"
TARBALL="${SRC_DIR}.tar.gz"
JOBS="${JOBS:-$( (nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo 2) )}"

for tool in make g++ curl; do
  command -v "$tool" >/dev/null 2>&1 || { echo "error: $tool is required" >&2; exit 1; }
done

if [ ! -d "$SRC_DIR" ]; then
  echo "[*] fetching Luau ${LUAU_TAG}"
  curl -fsSL -o "$TARBALL" \
    "https://codeload.github.com/luau-lang/luau/tar.gz/refs/tags/${LUAU_TAG}"
  mkdir -p "$(dirname "$SRC_DIR")"
  tar xzf "$TARBALL" -C "$(dirname "$SRC_DIR")"
fi

cd "$SRC_DIR"
echo "[*] building luau + luau-compile (-j${JOBS})"
make config=release -j"${JOBS}" luau luau-compile

if [ ! -x build/release/CLI/src/FileUtils.cpp.o ]; then
  make config=release -j"${JOBS}" build/release/CLI/src/FileUtils.cpp.o \
                              build/release/CLI/src/Flags.cpp.o
fi
if [ ! -f build/release/libluauanalysis.a ]; then
  echo "[*] building libluauanalysis.a (needed by luau-ast)"
  make config=release -j"${JOBS}" build/release/libluauanalysis.a
fi

echo "[*] linking luau-ast"
g++ -std=c++17 -O2 -DNDEBUG -fno-math-errno \
  -ICommon/include -IAst/include -IAnalysis/include -ICLI/include \
  CLI/src/Ast.cpp \
  build/release/CLI/src/FileUtils.cpp.o build/release/CLI/src/Flags.cpp.o \
  build/release/libluauanalysis.a build/release/libluauast.a \
  build/release/libluaucompiler.a build/release/libluaubytecode.a \
  build/release/libluauvm.a build/release/libluauconfig.a \
  build/release/libluaucommon.a \
  -o build/release/luau-ast

mkdir -p "${HERE}/bin"
for prog in luau luau-compile; do
  cp -f "build/release/${prog}" "${HERE}/bin/${prog}"
done
cp -f build/release/luau-ast "${HERE}/bin/luau-ast"
chmod +x "${HERE}"/bin/luau "${HERE}"/bin/luau-ast "${HERE}"/bin/luau-compile
# These are static-ish debug builds: stripping keeps ./bin under ~10 MB.
strip "${HERE}"/bin/luau "${HERE}"/bin/luau-ast "${HERE}"/bin/luau-compile 2>/dev/null || true

if [ "${KEEP_SOURCES:-0}" != "1" ]; then
  rm -rf "$SRC_DIR" "$TARBALL"
fi

echo "[*] installed:"
ls -l "${HERE}/bin"
echo "[*] smoke test"
SMOKE="$(mktemp -d)"
cat > "${SMOKE}/t.luau" <<'LUA'
local c3 = {}
c3[1] = function(Z) return Z end
LUA
"${HERE}/bin/luau-compile" --only-parse "${SMOKE}/t.luau"
echo "    luau-compile ok"
"${HERE}/bin/luau-ast" "${SMOKE}/t.luau" | grep -q AstExprIndexExpr
echo "    luau-ast ok"
echo 'print("    luau ok")' > "${SMOKE}/run.luau"
"${HERE}/bin/luau" "${SMOKE}/run.luau"
rm -rf "${SMOKE}"
echo "[*] done -- python3 tests/run_tests.py now runs the binary tests too"
