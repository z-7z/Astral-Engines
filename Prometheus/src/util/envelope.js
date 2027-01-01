'use strict';

// Input-envelope normalization, shared by every Prometheus entry point.
//
// The bot adapter reads the submitted file as latin1 (so arbitrary bytes
// in string literals survive round-tripping), which means a UTF-8 BOM
// arrives as the three characters \xef\xbb\xbf -- NOT as \ufeff. The
// previous BOM fix only stripped \ufeff, so it worked when deobfuscate()
// was called with a JS string in tests but never through the bot: every
// BOM-saved file (Windows editors, re-saved Discord attachments) failed
// in production while the unit test stayed green. Strip both forms.
//
// Also unwraps the other envelopes users actually paste: a shebang line
// and a Markdown code fence around the whole payload. Working samples
// are returned byte-identical: each strip only fires on an exact
// leading marker, never on Lua content.
function normalizeEnvelope(source) {
  if (typeof source !== 'string') return source;
  let out = source;
  // UTF-8 BOM as decoded text, and as latin1 bytes; a shebang line;
  // either can hide behind the other in re-saved files, so loop.
  for (;;) {
    if (out.charCodeAt(0) === 0xfeff) { out = out.slice(1); continue; }
    if (out.startsWith('\xef\xbb\xbf')) { out = out.slice(3); continue; }
    if (out.startsWith('#!')) { out = out.replace(/^#![^\n]*\n?/, ''); continue; }
    break;
  }
  // Markdown fence wrapping the whole payload: ```lua ... ```
  const fence = /^[ \t]*```[A-Za-z0-9_-]*[ \t]*\r?\n/.exec(out);
  if (fence) {
    const body = out.slice(fence[0].length);
    const close = /\r?\n[ \t]*```[ \t]*\r?\n?[ \t]*$/.exec(body);
    if (close) out = body.slice(0, close.index) + '\n';
  }
  return out;
}

// Preamble retry candidate: users paste a line of prose before the
// payload ("here is my script:"). Only ever used as a fallback when the
// normalized source does not parse/detect, and only accepted when the
// remainder itself parses and identifies as Prometheus (or the Rust
// format), so it cannot turn a non-Prometheus file into a success.
// Anchors are structural payload starts, not sample-specific text: a
// leading comment banner naming the family, or the VM wrapper shape
// `return (function(` / `return function(` at a line start.
function preambleCandidate(source) {
  if (typeof source !== 'string') return null;
  const lines = source.split('\n');
  for (let i = 1; i < Math.min(lines.length, 50); i++) {
    const line = lines[i];
    if (/^\s*--.*(?:prometheus|wearedevs)/i.test(line)
      || /^\s*return\s*\(?\s*function\s*\(/.test(line)) {
      return lines.slice(i).join('\n');
    }
  }
  return null;
}

module.exports = { normalizeEnvelope, preambleCandidate };
