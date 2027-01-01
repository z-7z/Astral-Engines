'use strict';

// Synthetic inputs only: nothing here is executed, outputs are parsed
// back with the engine's own parser to prove they stay valid Lua.

const test = require('node:test');
const assert = require('node:assert/strict');
const { parse } = require('../src/index');
const { unparse } = require('../src/lua/unparse');
const pipeline = require('../src/pipeline');

function organized(source) {
  const context = pipeline.run(parse(source), { only: ['09-fmt', '08-vars', '10-name'] });
  const code = context.source();
  parse(code);
  return code;
}

function maxLine(code) {
  return Math.max(...code.split('\n').map((line) => line.length));
}

test('a huge string literal is split into concatenated chunks, value intact', () => {
  const value = `first line\r\n${'x'.repeat(400)}\r\nlast "quoted" line`;
  const source = `local holder = { Script = ${JSON.stringify(value)} }`;
  const code = unparse(parse(source));
  parse(code);
  assert.ok(maxLine(code) <= 110, `max line ${maxLine(code)}`);
  assert.match(code, /\.\./);
  // Every chunk of the original value survives in order.
  const joined = [...code.matchAll(/"((?:\\.|[^"\\])*)"/g)]
    .map((match) => JSON.parse(`"${match[1]}"`)).join('');
  assert.equal(joined, value);
});

test('long method chains break before segments instead of one long line', () => {
  const code = unparse(parse(
    'local found = game:GetService("CoreGui"):WaitForChild("DevConsoleMaster")'
    + ':WaitForChild("DevConsoleWindow"):WaitForChild("DevConsoleUI")'
    + ':WaitForChild("MainView"):GetChildren()',
  ));
  parse(code);
  assert.ok(maxLine(code) <= 100, `max line ${maxLine(code)}`);
  assert.match(code, /\n\s+:WaitForChild/);
});

test('a packed measuring pass does not flatten a callback body', () => {
  const code = unparse(parse(
    'runService.RenderStepped:Connect(function() '
    + 'if enabled and player.Character ~= nil '
    + 'and player.Character:FindFirstChild("Humanoid") ~= nil '
    + 'and player.Character:FindFirstChild("HumanoidRootPart") ~= nil '
    + 'and player.Character.Humanoid.Health > 0 then print(player.Name) end end)',
  ));
  parse(code);
  assert.ok(maxLine(code) <= 110, `max line ${maxLine(code)}`);
});

test('iterator triples, pcall results and colliding hints get semantic names', () => {
  const context = pipeline.run(parse([
    'local a, b, c = pairs(players:GetPlayers())',
    'local d = game',
    'local e = game:GetService("Workspace")',
    'local f, g = pcall(function() return 1 end)',
    'local h = {}',
    'local i = false',
    'print(a, b, c, d, e, f, g, h, i, workspace)',
  ].join('\n')), { only: ['08-vars', '10-name'] });
  const code = context.source();
  parse(code);
  assert.match(code, /local iterator, state, control = pairs/);
  assert.match(code, /local game2 = game/);
  assert.match(code, /local workspace2 = game:GetService\("Workspace"\)/);
  assert.match(code, /local ok, result = pcall/);
  assert.match(code, /local data = \{\}/);
  assert.match(code, /local flag = false/);
  assert.doesNotMatch(code, /\bv\d+\b/);
});

test('lifted while-true iterator loops fold back into generic for', () => {
  const code = organized([
    'local a, b, c = pairs(players:GetPlayers())',
    'while true do',
    '  local d',
    '  c, d = a(b, c)',
    '  if c == nil then break end',
    '  print(c, d.Name)',
    'end',
  ].join('\n'));
  assert.match(code, /for key, value in pairs\(players:GetPlayers\(\)\) do/);
  assert.doesNotMatch(code, /while true/);
});

test('iterator fold refuses when the control is written or read afterwards', () => {
  const written = organized([
    'local a, b, c = pairs(items)',
    'while true do',
    '  local d',
    '  c, d = a(b, c)',
    '  if c == nil then break end',
    '  c = "reset"',
    '  print(d)',
    'end',
  ].join('\n'));
  assert.match(written, /while true do/);
  assert.match(written, /control = "reset"/);

  const readAfter = organized([
    'local a, b, c = pairs(items)',
    'while true do',
    '  local d',
    '  c, d = a(b, c)',
    '  if c == nil then break end',
    '  print(d)',
    'end',
    'print(c)',
  ].join('\n'));
  assert.match(readAfter, /while true do/);
});

test('iterator fold skips pure declarations between the triple and the loop', () => {
  const code = organized([
    'local a, b, c = pairs(items)',
    'local data = {}',
    'local seen = 0',
    'while true do',
    '  local d',
    '  c, d = a(b, c)',
    '  if c == nil then break end',
    '  seen = seen + 1',
    '  data[seen] = d',
    'end',
    'print(data, seen)',
  ].join('\n'));
  assert.match(code, /for key, value2? in pairs\(items\) do/);
  assert.match(code, /local data = \{\}/);
  assert.doesNotMatch(code, /while true/);
});

test('iterator fold refuses a call between the triple and the loop', () => {
  const code = organized([
    'local a, b, c = pairs(items)',
    'local stamp = tick()',
    'while true do',
    '  local d',
    '  c, d = a(b, c)',
    '  if c == nil then break end',
    '  print(d, stamp)',
    'end',
  ].join('\n'));
  assert.match(code, /while true do/);
});
