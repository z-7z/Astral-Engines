'use strict';

// Prometheus-Rust (prostone4/Prometheus-Rust) format support in the
// Prometheus engine: structural detection is fail-closed (the banner
// alone never identifies the format), Minify line-map files are
// beautified, and the VM lifter reconstructs known bytecode. The full
// official Strong sample (43,585B, seed 42) was verified during
// development: 11 instructions, 0 unresolved, all five original strings
// recovered. Samples are analysed statically, never executed.

const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');

const { deobfuscate, NotPrometheusError } = require(path.join(__dirname, '..', 'src', 'index'));
const { extractPrometheusRust } = require(path.join(__dirname, '..', 'src', 'prometheus-rust', 'extract'));
const lift = require(path.join(__dirname, '..', 'src', 'prometheus-rust', 'lift'));

test('banner alone does not identify Prometheus-Rust', () => {
  const source = '-- obfuscated by PrometheusRust leakd.fr\nprint("hi")\n';
  assert.equal(extractPrometheusRust(source).detected, false);
  assert.throws(() => deobfuscate(source), NotPrometheusError);
});

test('plain source is rejected', () => {
  assert.equal(extractPrometheusRust('print("hi")\n').detected, false);
  assert.throws(() => deobfuscate('print("hi")\n'), NotPrometheusError);
});

test('Minify line-map files are beautified without the map', () => {
  const result = deobfuscate(
    'local a=1 print(a)\nlocal b=2 print(b)\nlocal c=3 print(c)\n--!prom-line-map 1:1,2:2,3:3\n');
  assert.match(result.code, /print\(1\)/);
  assert.doesNotMatch(result.code, /prom-line-map/);
});

test('lifter reconstructs a known proto tree', () => {
  // Field keys and opcode ids are permuted per file in real output; the
  // lifter must work from the recovered map, not fixed numbers.
  const CODE = 3898373, CONSTANTS = 10670481, CHILDREN = 14504425, CAPTURES = 14136061;
  const proto = {
    [CODE]: {
      1: { 1: 7, 5: 1, 2: 1 },        // GLOBAL var_1 = print (a=1, b=1)
      2: { 1: 9, 5: 2, 2: 2 },        // LOAD var_2 = "marker" (a=2, b=2)
      3: { 1: 11, 5: 0, 2: 1, 3: { 1: 2 }, 4: 0 }, // CALL1 var_1(var_2)
      4: { 1: 13, 5: 0 },             // RETURN0
    },
    [CONSTANTS]: { 1: 'print', 2: 'marker' },
    [CHILDREN]: {},
    [CAPTURES]: {},
    999999: true,                      // vararg
    888888: 2,                         // max_register
  };
  const opcodeInfo = {
    map: { 7: 'GLOBAL', 9: 'LOAD', 11: 'CALL1', 13: 'RETURN0' },
    argSlots: { a: 5, b: 2, c: 3, d: 4 },
    fieldKeys: { code: CODE, constants: CONSTANTS, children: CHILDREN, captures: CAPTURES },
    countKey: -8732370,
    unresolved: [],
  };
  const lifted = lift._internals.liftProtoTree(proto, opcodeInfo);
  assert.match(lifted.code, /print\("marker"\)/);
  assert.equal(lifted.stats.unresolved.length, 0);
});

test('trivial marker copies do not identify Prometheus-Rust', () => {
  // A copied snippet/marker in a simple file is not runtime structure:
  // both globals without runtime mass, a lone/single-entry line-map, a
  // malformed or non-monotonic map, and a single __leakD_* mention.
  const fakes = [
    '__leakD_line_state={line=1}\nlocal s=__leakD_line_state\n'
      + '__leakD_map_error=function(e) return e end\nreturn 1\n',
    '__leakD_line_state={line=1}\nreturn 1\n',
    'print("hi")\n--!prom-line-map 1:1\n',
    '--!prom-line-map 1:1,2:2,3:3\n',
    'local x=1 print(x) local y=2 print(y)\n--!prom-line-map soon\n',
    'local a=1 print(a)\nlocal b=2 print(b)\nlocal c=3 print(c)\n--!prom-line-map 3:1,2:2,1:3\n',
  ];
  for (const fake of fakes) assert.equal(extractPrometheusRust(fake).detected, false, fake);
});

test('reformatted Minify line-map still identifies', () => {
  const source = 'local a=1 print(a)\nlocal b=2 print(b)\nlocal c=3 print(c)\n'
    + '  --!prom-line-map 1 : 1 , 2 : 2 , 3 : 3\r\n-- end\r\n';
  assert.equal(extractPrometheusRust(source).detected, true);
  const result = deobfuscate(source);
  assert.doesNotMatch(result.code, /prom-line-map/);
});

test('lifter output uses evidence-based names and folded guards', () => {
  // Hand-encoded proto (permuted field keys / opcode ids / arg slots):
  //   local Players = game:GetService("Players")
  //   if not Players then return end
  //   local LocalPlayer = Players.LocalPlayer
  //   if not LocalPlayer then return end
  //   print(LocalPlayer.Name) print(Players)
  //   return {ShadowProtection = function() print("shadow on") end}
  const CODE = 3898373, CONSTANTS = 10670481, CHILDREN = 14504425, CAPTURES = 14136061;
  const OPS = ['GLOBAL', 'LOAD', 'GETTABLE', 'CALL1', 'CALL2', 'CALL0', 'JFALSE',
    'TABLE', 'SETTABLE', 'CLOSURE', 'RETURN0', 'RETURN1'];
  const idOf = {}; const map = {};
  OPS.forEach((op, i) => { idOf[op] = 100 + i * 7; map[idOf[op]] = op; });
  const slots = { a: 5, b: 2, c: 3, d: 4 };
  const list = (arr) => { const t = {}; arr.forEach((v, i) => { t[i + 1] = v; }); return t; };
  const encode = (items, labels) => {
    const code = {};
    items.forEach(([op, a, b, c, d], i) => {
      const ins = { 1: idOf[op] };
      const put = (slot, v) => {
        if (v === undefined) return;
        ins[slot] = Array.isArray(v) ? list(v) : (labels[v] ?? v);
      };
      put(slots.a, a); put(slots.b, b); put(slots.c, c); put(slots.d, d);
      code[i + 1] = ins;
    });
    return code;
  };
  const child = {
    [CODE]: encode([
      ['GLOBAL', 1, 1], ['LOAD', 2, 2], ['CALL1', 0, 1, [2], 0], ['RETURN0'],
    ], {}),
    [CONSTANTS]: list(['print', 'shadow on']),
    [CHILDREN]: {}, [CAPTURES]: {}, 888888: 2,
  };
  const items = [
    ['GLOBAL', 1, 1],                                     // game
    ['LOAD', 2, 2], ['GETTABLE', 3, 1, 2], ['LOAD', 4, 3],
    ['CALL2', 5, 3, [1, 4], 1],                           // Players
    ['JFALSE', 5, 'ret'],
    ['LOAD', 6, 4], ['GETTABLE', 7, 5, 6],                // LocalPlayer
    ['JFALSE', 7, 'ret'],
    ['GLOBAL', 8, 5], ['LOAD', 9, 6], ['GETTABLE', 10, 7, 9],
    ['CALL1', 0, 8, [10], 0], ['CALL1', 0, 8, [5], 0],
    ['TABLE', 11], ['LOAD', 12, 7], ['CLOSURE', 13, 1],
    ['SETTABLE', 11, 12, 13],
    ['RETURN1', 11],
    ['RETURN0'],
  ];
  const proto = {
    [CODE]: encode(items, { ret: items.length }),
    [CONSTANTS]: list(['game', 'GetService', 'Players', 'LocalPlayer', 'print', 'Name', 'ShadowProtection']),
    [CHILDREN]: list([child]),
    [CAPTURES]: {}, 999999: true, 888888: 13,
  };
  const lifted = lift._internals.liftProtoTree(proto, {
    map, argSlots: slots,
    fieldKeys: { code: CODE, constants: CONSTANTS, children: CHILDREN, captures: CAPTURES },
    countKey: -8732370, unresolved: [],
  });
  assert.match(lifted.code, /local Players = game:GetService\("Players"\)/);
  assert.match(lifted.code, /if not Players then\n {4}return\nend/);
  assert.match(lifted.code, /local LocalPlayer = Players\.LocalPlayer/);
  assert.match(lifted.code, /if not LocalPlayer then/);
  assert.match(lifted.code, /print\(LocalPlayer\.Name\)/);
  assert.match(lifted.code, /ShadowProtection = function\(\)/);
  assert.doesNotMatch(lifted.code, /\bvar_\d+\b/);
  assert.equal(lifted.stats.unresolved.length, 0);
  assert.ok(lifted.stats.beautify.semanticNames >= 2);
});

test('lifter folds pack+TAKE multi-returns and names accumulators/params', () => {
  // Hand-encoded protos (permuted keys/ids/slots as above):
  //   local success, result = pcall(fn)   (compiler shape: pack + TAKE)
  //   local total = 0; for i = 1, 10 do total = total + i end
  //   table.sort(items, function(a, b) return a < b end)
  //   {__index = function(self, key) return "fallback" end}
  //   local text = arg or {}              (and/or with CLEAR else-branch)
  const CODE = 3898373, CONSTANTS = 10670481, CHILDREN = 14504425, CAPTURES = 14136061;
  const OPS = ['GLOBAL', 'LOAD', 'GETTABLE', 'SETTABLE', 'CALL1', 'CALL2', 'CALL0',
    'JFALSE', 'JTRUE', 'JMP', 'TABLE', 'EXPAND', 'CLOSURE', 'RETURN0', 'RETURN1',
    'RETURN2', 'TAKE', 'MOVE', 'CLEAR', 'ADD', 'LT', 'FORPREP', 'FORCHECK', 'FORNEXT'];
  const idOf = {}; const map = {};
  OPS.forEach((op, i) => { idOf[op] = 100 + i * 7; map[idOf[op]] = op; });
  const slots = { a: 5, b: 2, c: 3, d: 4 };
  const list = (arr) => { const t = {}; arr.forEach((v, i) => { t[i + 1] = v; }); return t; };
  const encode = (items, labels = {}) => {
    const code = {};
    items.forEach(([op, a, b, c, d], i) => {
      const ins = { 1: idOf[op] };
      const put = (slot, v) => {
        if (v === undefined) return;
        ins[slot] = Array.isArray(v) ? list(v) : (labels[v] ?? v);
      };
      put(slots.a, a); put(slots.b, b); put(slots.c, c); put(slots.d, d);
      code[i + 1] = ins;
    });
    return code;
  };
  const protoOf = (items, constants, children = [], extra = {}) => ({
    [CODE]: encode(items, extra.labels || {}),
    [CONSTANTS]: list(constants),
    [CHILDREN]: list(children),
    [CAPTURES]: {},
    888888: 40,
    ...(extra.params ? { 777001: list(extra.params) } : {}),
  });
  const liftTree = (proto) => lift._internals.liftProtoTree(proto, {
    map, argSlots: slots,
    fieldKeys: { code: CODE, constants: CONSTANTS, children: CHILDREN, captures: CAPTURES },
    countKey: -8732370, unresolved: [],
  });

  const risky = protoOf([['LOAD', 1, 1], ['RETURN1', 1]], ['risky-result']);
  const pcallProto = protoOf([
    ['CLOSURE', 1, 1], ['GLOBAL', 2, 1], ['CALL1', 20, 2, [1], -1],
    ['TAKE', 3, 20, 1], ['TAKE', 4, 20, 2],
    ['GLOBAL', 5, 2], ['CALL2', 0, 5, [3, 4], 0], ['RETURN2', 3, 4],
  ], ['pcall', 'print'], [risky]);
  const pcallLifted = liftTree(pcallProto);
  assert.match(pcallLifted.code, /local success, result = pcall\(/);
  assert.doesNotMatch(pcallLifted.code, /table\.pack/);
  assert.equal(pcallLifted.stats.unresolved.length, 0);

  // Pack read elsewhere (pack.n) must not fold: constants/semantics kept.
  const packKept = liftTree(protoOf([
    ['CLOSURE', 1, 1], ['CALL0', 20, 1, [], -1],
    ['TAKE', 3, 20, 1], ['LOAD', 9, 2], ['GETTABLE', 4, 20, 9],
    ['RETURN2', 3, 4],
  ], ['unused', 'n'], [risky]));
  assert.match(packKept.code, /table\.pack\(/);

  const sumProto = protoOf([
    ['LOAD', 1, 1], ['LOAD', 2, 2], ['LOAD', 3, 3], ['LOAD', 4, 2],
    ['FORPREP', 2, 3, 4], ['FORCHECK', 5, 2, 3, 4], ['JFALSE', 5, 11],
    ['MOVE', 6, 2], ['ADD', 1, 1, 6], ['FORNEXT', 2, 3, 0, 8],
    ['RETURN1', 1],
  ], [0, 1, 10]);
  assert.match(liftTree(sumProto).code, /local total = 0\nfor i = 1, 10 do\n {4}total = total \+ i/);

  const compare = protoOf([['LT', 3, 1, 2], ['RETURN1', 3]], [], [], { params: [1, 2] });
  const sortProto = protoOf([
    ['TABLE', 1], ['LOAD', 2, 1], ['LOAD', 3, 2], ['EXPAND', 1, 1, [2, 3]],
    ['GLOBAL', 4, 3], ['LOAD', 9, 4], ['GETTABLE', 5, 4, 9],
    ['CLOSURE', 6, 1], ['CALL2', 0, 5, [1, 6], 0], ['RETURN1', 1],
  ], [5, 9, 'table', 'sort'], [compare]);
  const sortLifted = liftTree(sortProto);
  assert.match(sortLifted.code, /local function compare\(a, b\)/);
  assert.match(sortLifted.code, /table\.sort\(items, compare\)/);

  const indexFn = protoOf([['LOAD', 3, 1], ['RETURN1', 3]], ['fallback'], [], { params: [1, 2] });
  const metaProto = protoOf([
    ['TABLE', 1], ['TABLE', 2], ['LOAD', 3, 1], ['CLOSURE', 4, 1],
    ['SETTABLE', 2, 3, 4], ['GLOBAL', 5, 2], ['CALL2', 6, 5, [1, 2], 1],
    ['RETURN1', 6],
  ], ['__index', 'setmetatable'], [indexFn]);
  assert.match(liftTree(metaProto).code, /__index = function\(self, key\)/);

  const defaultsFn = protoOf([
    ['MOVE', 3, 1], ['JTRUE', 1, 'skip'], ['TABLE', 2], ['MOVE', 3, 2],
    ['JMP', 'have'], ['CLEAR', 1], ['RETURN1', 3],
  ], [], [], { params: [1], labels: { skip: 6, have: 7 } });
  const defaultsProto = protoOf(
    [['CLOSURE', 1, 1], ['RETURN1', 1]], [], [defaultsFn]);
  assert.match(liftTree(defaultsProto).code, /arg_1 or \{\}/);
});

test('BOM/shebang do not break opcode recovery; failure is a labeled partial, never error-only', () => {
  // Regression: extract.js stripped a UTF-8 BOM / shebang line but
  // opcodes.js parsed the raw source, so a re-saved Strong file was
  // detected, routed to the lifter, and delivered as an error-only
  // file ("proto/opcode recovery failed").
  const { recoverOpcodeMap } = require(path.join(__dirname, '..', 'src', 'prometheus-rust', 'opcodes'));
  for (const prefix of ['\ufeff', '#!/usr/bin/env lua\n']) {
    const info = recoverOpcodeMap(`${prefix}print("hi")\n`);
    assert.equal(info.stats.parseError, undefined, JSON.stringify(prefix));
  }
  // Full official Strong sample when present in the tree (tests branch
  // outputs/): BOM and shebang variants must lift cleanly, unresolved=0.
  const fs = require('node:fs');
  const samplePath = path.join(__dirname, '..', '..', 'outputs', 'prometheus-rust',
    'prometheus-rust-strong.encrypted.luau');
  if (fs.existsSync(samplePath)) {
    const sample = fs.readFileSync(samplePath, 'utf8');
    for (const prefix of ['', '\ufeff', '#!/usr/bin/env lua\n']) {
      const result = deobfuscate(prefix + sample);
      assert.equal(result.detected.prometheusRust, true);
      assert.equal(result.detected.partial, false);
      assert.equal(result.stats['lift.missing-entry'], 0);
      assert.match(result.code, /print\("deobf baby ez "\)/);
      assert.doesNotMatch(result.code, /proto\/opcode recovery failed/);
    }
  }
  // Forced recovery failure: labeled partial with recovered strings,
  // and no error(...) stub as the delivered code.
  const failed = lift.liftPrometheusRust('print("hi")\n', {
    extract: {
      detected: true, errors: [], proto: null,
      strings: new Map([[1, 'recovered-marker']]),
    },
    opcodeInfo: { map: {}, argSlots: null, stats: { parseError: 'simulated' } },
  });
  assert.equal(failed.partial, true);
  assert.match(failed.code, /\[partial: proto\/opcode recovery failed/);
  assert.match(failed.code, /recovered-marker/);
  assert.doesNotMatch(failed.code, /error\(/);
});
