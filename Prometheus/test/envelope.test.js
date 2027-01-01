'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { deobfuscate, normalizeEnvelope } = require('../src');
const { preambleCandidate } = require('../src/util/envelope');

test('envelope: latin1 BOM bytes (the bot adapter form) are stripped', () => {
  // Regression: bot-adapter.js reads the file as latin1, so a UTF-8
  // BOM arrives as \xef\xbb\xbf, never \ufeff. The decoded-only strip
  // passed unit tests while every BOM-saved file failed in the bot.
  const plain = 'local sample = 1\nreturn sample\n';
  for (const prefix of ['\ufeff', '\xef\xbb\xbf', '#!/usr/bin/env lua\n',
    '#!/usr/bin/env lua\n\xef\xbb\xbf']) {
    const result = deobfuscate(prefix + plain, { detect: false });
    assert.match(result.code, /return 1/, JSON.stringify(prefix));
  }
  assert.equal(normalizeEnvelope(plain), plain); // working input untouched
  assert.equal(normalizeEnvelope('```lua\n' + plain + '```\n'), plain);
  assert.equal(normalizeEnvelope('```\n' + plain + '```'), plain);
});

test('envelope: prose preamble retries only into a detected payload', () => {
  assert.equal(preambleCandidate('print("hi")\n'), null);
  // Plain code behind prose must NOT become a Prometheus success.
  assert.throws(
    () => deobfuscate('here is my script:\nreturn (function() return 1 end)()\n'),
    /unsupported Prometheus payload/);
});
