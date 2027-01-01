'use strict';

// Goto cleanup (beautify/jumps) and the 09-fmt step that drives it.
// Fixtures are synthetic (own code): a bounded leaving tail copied to the
// goto site, a shared tail reached from a sibling branch (the shape real
// Vmify lifts leave behind), and a goto that must survive because its tail
// is not provably movable. Regression: TAIL_STATEMENTS / TAIL_NODES /
// LEAVING_KINDS were referenced but never defined, so clean/pull threw
// ReferenceError on real goto-bearing chunks and 09-fmt skipped beautify
// entirely whenever any goto remained.

const test = require('node:test');
const assert = require('node:assert/strict');
const { parse, unparse } = require('../src');
const jumps = require('../src/beautify/jumps');
const fmt = require('../src/steps/09-fmt');
const { Context } = require('../src/pipeline');

function cleaned(source) {
  const chunk = parse(source);
  for (let round = 0; round < 8; round += 1) {
    if (!jumps.clean(chunk) && !jumps.pull(chunk)) break;
  }
  return unparse(chunk);
}

test('bounded leaving tail is copied to the goto site', () => {
  const out = cleaned(
    'local function f(x) if x then goto L end print(1) ::L:: print(2) return 3 end',
  );
  assert.doesNotMatch(out, /goto|::L::/);
  assert.match(out, /if x then\s+print\(2\)\s+return 3\s+end/);
});

test('shared tail reached from sibling branches is structured', () => {
  const out = cleaned(
    'local function f(a, b) if a then if not b then print(0) return '
    + 'else a = 1 ::L1:: print(2) ::L2:: return end else goto L1 end '
    + 'print(9) goto L2 end',
  );
  assert.doesNotMatch(out, /goto|::L[12]::/);
  assert.match(out, /else\s+print\(2\)\s+return\s+end/);
});

test('goto into a branch-local tail is not copied across scopes', () => {
  // The tail reads `t`, a local declared only inside the labelled branch;
  // copying it to the goto site would change what `t` resolves to.
  const out = cleaned(
    'local function f(x) if x then local t = 1 ::L:: print(t) return end '
    + 'goto L end',
  );
  assert.match(out, /goto L/);
});

test('09-fmt beautifies goto-bearing chunks instead of skipping', () => {
  const chunk = parse(
    'local function f(x) local a = x local b = a if b then goto L end '
    + 'print(b) ::L:: return b end',
  );
  const context = new Context(chunk, {});
  fmt.run(context);
  const out = unparse(chunk);
  assert.doesNotMatch(out, /goto/);
  assert.ok(
    !context.warnings.some((w) => /formatting skipped/.test(w.message)),
    'formatting must not be skipped because a goto was present',
  );
});

test('dangling goto at the end of a repeat body is dropped', () => {
  // VM lifting can structure the label block away, leaving a jump Lua
  // would reject; at the end of the block it is plain fallthrough.
  const out = cleaned('repeat wait(1) goto L until x');
  assert.doesNotMatch(out, /goto/);
  assert.match(out, /until x/);
});

test('dangling goto with following statements is left alone', () => {
  const out = cleaned('goto L print(1)');
  assert.match(out, /goto L/);
});
