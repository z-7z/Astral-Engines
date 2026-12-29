'use strict';

/*
 * wYnFuscate static engine (initial).
 *
 * The sample is never executed. Everything is read from the text: the
 * per-sample base91 alphabet table, the encoded blob, plain strings and
 * environment-probe names.
 *
 * Fingerprint assessment, with evidence:
 * - The base91 alphabet is a table inside the sample itself, so the outer
 *   layer decodes with material the sample carries.
 * - The constant pool is already reconstructed statically by the existing
 *   wYnFuscate constant dumper (static key search validated against the
 *   pool), which proves constant decryption does not need a live client
 *   environment fingerprint.
 * - Environment probes (getfenv/debug/identifyexecutor...) are anti-tamper
 *   checks layered in the VM; nothing observed makes the payload key a
 *   function of a real executor fingerprint the way Centurion's is.
 * So static lifting is feasible: decode layers, recover constants, then
 * lift the VM. This engine decodes the constant-pool container
 * (base91 + LZ) and delivers source-only Luau labelled partial;
 * VM bytecode lifting is next.
 *
 * Container format facts cross-checked against the Apache-2.0
 * Melodieshusband/Wynfuscate-deobf static tool (attribution: Meloten);
 * implementation here is original. axom0022/wynfuscate-deobf-byaxom has
 * no licence, so none of its code is copied.
 */

const fs = require('node:fs/promises');

const PROBE_GLOBALS = [
  'getfenv', 'setfenv', 'getmetatable', 'setmetatable', 'rawget', 'rawset',
  'pcall', 'xpcall', 'select', 'type', 'tostring', 'tonumber', 'unpack',
  'loadstring', 'load', 'string.dump', 'debug.info', 'debug.getinfo',
  'debug.traceback', 'debug.sethook', 'hookfunction', 'checkcaller',
  'getgenv', 'getrenv', 'getreg', 'getgc', 'islclosure', 'newcclosure',
  'identifyexecutor', 'getrawmetatable', 'setreadonly', 'isreadonly',
  'game', 'workspace', 'Instance', 'Vector3', 'CFrame',
];

function longBracketLiterals(source) {
  const out = [];
  const re = /\[(=*)\[([\s\S]*?)\]\1\]/g;
  let match;
  while ((match = re.exec(source)) !== null) out.push(match[2]);
  return out;
}

/* Per-sample alphabet: a table constructor mapping 91 byte values onto a
 * permutation of 0..90. Returns Map(byte -> digit) or null. */
function findAlphabetTable(source) {
  const tableRe = /\{([^{}]*)\}/g;
  let match;
  while ((match = tableRe.exec(source)) !== null) {
    const body = match[1];
    const pairs = [...body.matchAll(/\[(\d+)\]\s*=\s*(\d+)/g)];
    if (pairs.length !== 91) continue;
    const digits = new Map();
    const values = new Set();
    let ok = true;
    for (const [, key, value] of pairs) {
      const k = Number(key); const v = Number(value);
      if (digits.has(k) || v < 0 || v > 90) { ok = false; break; }
      digits.set(k, v); values.add(v);
    }
    if (ok && values.size === 91) return digits;
  }
  return null;
}

/* basE91: 13 bits per symbol, LSB first, bytes little-endian. */
function decodeBase91(symbols) {
  const out = [];
  let buffer = 0;
  let bits = 0;
  for (const value of symbols) {
    buffer |= value << bits;
    bits += 13;
    while (bits > 7) {
      out.push(buffer & 0xff);
      buffer >>= 8;
      bits -= 8;
    }
    buffer &= 0x1fffff;
  }
  if (bits > 0) out.push(buffer & 0xff);
  return Uint8Array.from(out);
}

function decodeBlob(source, alphabet) {
  let best = null;
  for (const literal of longBracketLiterals(source)) {
    if (literal.length < 91) continue;
    const symbols = [];
    let ok = true;
    for (let i = 0; i < literal.length; i += 1) {
      const digit = alphabet.get(literal.charCodeAt(i));
      if (digit === undefined) { ok = false; break; }
      symbols.push(digit);
    }
    if (!ok) continue;
    if (!best || symbols.length > best.symbols) {
      best = { symbols: symbols.length, bytes: decodeBase91(symbols) };
    }
  }
  return best;
}


/* Correct basE91: digit pairs combine to 13/14-bit groups. */
function decodeBase91Digits(digits) {
  const out = [];
  let pending = -1; let acc = 0; let nbits = 0;
  for (const digit of digits) {
    if (pending < 0) { pending = digit; continue; }
    pending += digit * 91;
    acc += pending * (2 ** nbits);
    nbits += (pending % 8192) > 88 ? 13 : 14;
    while (nbits >= 8) { out.push(acc % 256); acc = Math.floor(acc / 256); nbits -= 8; }
    pending = -1;
  }
  if (pending >= 0) {
    acc += pending * (2 ** nbits); nbits += 7;
    while (nbits >= 8) { out.push(acc & 0xff); acc >>= 8; nbits -= 8; }
  }
  return Uint8Array.from(out);
}

function luaUnescape(body) {
  const out = [];
  const esc = { n: 10, t: 9, r: 13, a: 7, b: 8, f: 12, v: 11, '\\': 92, '"': 34, "'": 39 };
  for (let i = 0; i < body.length; i += 1) {
    const c = body[i];
    if (c !== '\\') { out.push(c.charCodeAt(0) & 0xff); continue; }
    i += 1; const d = body[i];
    if (d >= '0' && d <= '9') {
      let j = i;
      while (j < body.length && j < i + 3 && body[j] >= '0' && body[j] <= '9') j += 1;
      out.push(Number(body.slice(i, j)) & 0xff); i = j - 1;
    } else out.push(esc[d] ?? (d ? d.charCodeAt(0) : 92));
  }
  return Uint8Array.from(out);
}

/* LZ layer inside the container: flag bytes, literal or back-reference. */
function lzExpand(data, total) {
  const out = [];
  let pos = 0;
  const at = i => (i < data.length ? data[i] : 0);
  while (out.length < total) {
    let flags = at(pos); pos += 1;
    for (let k = 0; k < 8 && out.length < total; k += 1) {
      const bit = flags & 1; flags >>= 1;
      if (!bit) { out.push(at(pos)); pos += 1; continue; }
      const lo = at(pos); const hi = at(pos + 1); pos += 2;
      const top = Math.floor(hi / 16);
      let dist = top * 256 + lo;
      if (top === 15) { dist = at(pos) * 256 + lo; pos += 1; }
      const low = hi - top * 16;
      let length = low + 3;
      if (low === 15) {
        let extra = 0;
        for (;;) { const x = at(pos); pos += 1; extra += x; if (x !== 255) break; }
        length = 18 + extra;
      }
      const start = out.length - (dist + 1);
      for (let j = 0; j < length && out.length < total; j += 1) {
        out.push(start + j >= 0 && start + j < out.length ? out[start + j] : 0);
      }
    }
  }
  return Uint8Array.from(out);
}

function deltaVarints(data, count) {
  const vals = [];
  let acc = 0; let cur = 0; let shift = 0;
  for (const byte of data) {
    cur += (byte % 128) * (2 ** shift);
    if (byte < 128) { acc += cur; vals.push(acc); cur = 0; shift = 0; } else shift += 7;
    if (vals.length >= count) break;
  }
  return vals;
}

/* Constant-pool container: one packed literal sliced into pool bytes and
 * an offset table. Returns record inventory or null for other layouts. */
function parseConstantPool(source, alphabet) {
  const anchored = /local \w+=\{((?:\[\d+\]=\d+,?){80,})\}local \w+=function\(\w+\)return/.exec(source);
  if (anchored) {
    alphabet = new Map([...anchored[1].matchAll(/\[(\d+)\]=(\d+)/g)].map(m => [Number(m[1]), Number(m[2])]));
  }
  if (!alphabet) return null;
  let slice = /=(\w+):sub\(1,(\d+)\)local \w+=\1:sub\((\d+),(\d+)\)/.exec(source);
  let rawPool = false;
  if (slice && !/=\w+\(\w+,\d+\)return \w+\[\w+\]end/.test(source)) rawPool = true;
  if (!slice) {
    // Four-segment layout: pool segment is stored uncompressed.
    const segments = [...source.matchAll(/(\w+):sub\((\d+),(\d+)\)/g)];
    if (segments.length >= 2 && segments[0][2] === '1') {
      slice = [segments[0][0], segments[0][1], segments[0][3], segments[1][2], segments[1][3]];
      rawPool = true;
    }
  }
  if (!slice) return null;
  const packedMatch = new RegExp(`local ${slice[1]}="((?:[^"\\\\]|\\\\.)*)"`).exec(source);
  const totalMatch = /=\w+\(\w+,(\d+)\)return \w+\[\w+\]end/.exec(source);
  const countMatch = /while \w+<=(\d+) do local \w+=\w+\[\w+\]if not/.exec(source);
  if (!packedMatch || (!totalMatch && !rawPool) || !countMatch) return null;
  const packed = luaUnescape(packedMatch[1]);
  const digitsOf = bytes => {
    const digits = [];
    for (const byte of bytes) { const d = alphabet.get(byte); if (d !== undefined) digits.push(d); }
    return digits;
  };
  const total = totalMatch ? Number(totalMatch[1]) : 0;
  const count = Number(countMatch[1]);
  if (!((rawPool || (total > 0 && total <= 64 * 1024 * 1024)) && count > 0 && count <= 200000)) return null;
  const poolRaw = decodeBase91Digits(digitsOf(packed.subarray(0, Number(slice[2]))));
  const buffer = rawPool ? poolRaw : lzExpand(poolRaw, total);
  const offsets = deltaVarints(
    decodeBase91Digits(digitsOf(packed.subarray(Number(slice[3]) - 1, Number(slice[4])))), count);
  const recordLengths = [];
  for (const offset of offsets) {
    const at = offset - 1;
    if (at < 0 || at + 4 > buffer.length) { recordLengths.push(null); continue; }
    recordLengths.push((buffer[at] | (buffer[at + 1] << 8) | (buffer[at + 2] << 16) | (buffer[at + 3] << 24)) >>> 0);
  }
  const valid = recordLengths.filter(n => n !== null && n <= 1024 * 1024).length;
  return { bufferBytes: buffer.length, records: offsets.length, validRecords: valid, recordLengths };
}


const B85_ALPHABET = '0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ.-:+=^!/*?&<>()[]{}@%$#';

/* LZMA range-coder layer used by the enhanced-vm-compress wrapper.
 * Standard LZMA1 state machine with the wrapper's fixed probability
 * layout; first 4 bytes are the little-endian output length. */
function lzmaDecode(data) {
  if (!data || data.length < 10) return null;
  const outLen = (data[0] | (data[1] << 8) | (data[2] << 16) | (data[3] << 24)) >>> 0;
  if (!(outLen > 0 && outLen <= 256 * 1024 * 1024)) return null;
  let pos = 4;
  const byte = () => (pos < data.length ? data[pos++] : (pos += 1, 0));
  let range = 0xffffffff;
  let code = 0;
  for (let i = 0; i < 5; i += 1) code = code * 256 + byte();
  const probs = new Array(8129).fill(1024);
  const TOP = 1 << 24;
  function bit(i) {
    if (range < TOP) { range *= 256; code = code * 256 + byte(); }
    const p = probs[i];
    const bound = Math.floor(range / 2048) * p;
    if (code < bound) { range = bound; probs[i] = p + Math.floor((2048 - p) / 32); return 0; }
    range -= bound; code -= bound; probs[i] = p - Math.floor(p / 32); return 1;
  }
  function tree(a, n) {
    let m = 1;
    for (let i = 0; i < n; i += 1) m = m + m + bit(a + m);
    return m - (1 << n);
  }
  function bitTree(a, n, c) {
    let m = 1;
    for (let i = 0; i < n; i += 1) {
      if (bit(a + c) === 0) { c += m; m += m; } else { m += m; c += m; }
    }
    return c - m;
  }
  function direct(n, b) {
    for (let i = 0; i < n; i += 1) {
      if (range < TOP) { range *= 256; code = code * 256 + byte(); }
      range = Math.floor(range / 2);
      b += b;
      if (code >= range) { code -= range; b += 1; }
    }
    return b;
  }
  const G92 = 0; const A72 = 128; const P3 = 384; const V4 = 896; const G9 = 1408; const J2 = 1664;
  const Q9 = 1680; const M5 = 1692; const P9 = 1704; const E3 = 1716; const B9 = 1728; const L6 = 1984;
  function lenDec(a) {
    if (bit(a + 1) === 0) return tree(a + 1, 3);
    if (bit(a + 1 + 8) === 0) return tree(a + 1 + 8, 3) + 8;
    return tree(a + 1 + 256, 8) + 16;
  }
  const out = [];
  let state = 0;
  let rep0 = 1; let rep1 = 1; let rep2 = 1; let rep3 = 1;
  let prev = 0;
  while (out.length < outLen) {
    if (bit(G9 + 1 + state) === 0) {
      const base = L6 + 1 + Math.floor(prev / 32) * 768;
      let symbol = 1;
      if (state < 7) {
        while (symbol < 256) symbol = symbol + symbol + bit(base + symbol);
      } else {
        let matchByte = out[out.length - rep0];
        let matchBit = 256;
        while (symbol < 256) {
          matchByte = (matchByte * 2) % 512;
          const prevMatchBit = matchBit;
          if (matchBit !== 0) matchBit = matchByte >= 256 ? 256 : 0;
          const idx = base + matchBit + prevMatchBit + symbol;
          if (bit(idx) === 0) {
            symbol += symbol;
            if (prevMatchBit !== 0) matchBit = 256 - matchBit;
          } else symbol = symbol + symbol + 1;
        }
      }
      symbol %= 256;
      out.push(symbol); prev = symbol;
      state = state < 4 ? 0 : state < 10 ? state - 3 : state - 6;
    } else {
      let length = 0;
      let shortRep = false;
      if (bit(Q9 + 1 + state) === 0) {
        state += 12;
        length = lenDec(V4);
      } else if (bit(M5 + 1 + state) === 0) {
        if (bit(A72 + 1 + state) === 0) {
          const c = out[out.length - rep0];
          out.push(c); prev = c;
          state = state < 7 ? 9 : 11;
          shortRep = true;
        }
      } else {
        let rep;
        if (bit(P9 + 1 + state) === 0) rep = rep1;
        else if (bit(E3 + 1 + state) === 0) { rep = rep2; rep2 = rep1; }
        else { rep = rep3; rep3 = rep2; rep2 = rep1; }
        rep1 = rep0; rep0 = rep;
      }
      if (!shortRep) {
        if (state < 12) {
          state = state < 7 ? 8 : 11;
          length = lenDec(P3);
        }
        if (state >= 12) {
          let slot = tree(B9 + 1 + Math.min(length, 3) * 64, 6);
          if (slot >= 4) {
            const footerBits = Math.floor(slot / 2) - 1;
            let dist = 2 + (slot % 2);
            if (slot < 14) {
              dist *= (1 << footerBits);
              dist = bitTree(G92 + 1, footerBits, dist + 1);
            } else {
              dist = direct(footerBits - 4, dist);
              dist = dist * 16 + bitTree(J2 + 1, 4, 1);
            }
            slot = dist;
          }
          rep3 = rep2; rep2 = rep1; rep1 = rep0; rep0 = slot + 1;
          state = state < 19 ? 7 : 10;
        }
        length += 2;
        for (let i = 0; i < length && out.length < outLen; i += 1) {
          const c = out[out.length - rep0];
          out.push(c); prev = c;
        }
      }
    }
  }
  return Uint8Array.from(out);
}

/* enhanced-vm-compress wrapper: permuted string chunks, 25-byte prefix,
 * base85, then the LZMA layer. Returns inner source text or null. */
function unpackEnhancedVm(source) {
  const permMatch = /local\s+\w+\s*=\{(\d+(?:\s*,\s*\d+){80,})\}/.exec(source);
  if (!permMatch) return null;
  const perm = permMatch[1].split(',').map(Number);
  const arrStart = source.indexOf('{', permMatch.index + permMatch[0].length);
  if (arrStart < 0) return null;
  const chunks = [];
  let pos = arrStart + 1;
  for (;;) {
    const ws = /^\s*,?\s*/.exec(source.slice(pos));
    pos += ws[0].length;
    const sm = /^"((?:[^"\\]|\\.)*)"/.exec(source.slice(pos)) || /^'((?:[^'\\]|\\.)*)'/.exec(source.slice(pos));
    if (!sm) break;
    chunks.push(Buffer.from(luaUnescape(sm[1])).toString('latin1'));
    pos += sm[0].length;
  }
  if (chunks.length < perm.length) return null;
  const ordered = new Array(perm.length).fill(null);
  for (let i = 0; i < perm.length; i += 1) ordered[perm[i] - 1] = chunks[i];
  const joined = ordered.filter(x => x !== null).join('');
  const map85 = new Map([...B85_ALPHABET].map((c, i) => [c, i]));
  // Prefix length varies per build; accept the offset whose LZMA header
  // is plausible and whose inner text is recognisable source.
  for (let offset = 0; offset <= 80; offset += 1) {
    const body = joined.slice(offset);
    const raw = [];
    for (let i = 0; i < body.length; i += 5) {
      let h = 0;
      for (let k = 0; k < 5; k += 1) h = h * 85 + (map85.get(body[i + k]) || 0);
      raw.push(Math.floor(h / 16777216) % 256, Math.floor(h / 65536) % 256,
        Math.floor(h / 256) % 256, h % 256);
    }
    const declared = (raw[0] | (raw[1] << 8) | (raw[2] << 16) | (raw[3] << 24)) >>> 0;
    if (!(declared > 1000 && declared < 8 * 1024 * 1024)) continue;
    const inner = lzmaDecode(Uint8Array.from(raw));
    if (!inner) continue;
    const text = Buffer.from(inner).toString('latin1');
    if (/wynfuscate|return\s*\(?function/.test(text.slice(0, 4096))) return text;
  }
  return null;
}

function plainStrings(source) {
  source = source.replace(/\[(=*)\[[\s\S]*?\]\1\]/g, '""');
  const seen = new Set();
  const out = [];
  const re = /"((?:[^"\\]|\\.)*)"|'((?:[^'\\]|\\.)*)'/g;
  let match;
  while ((match = re.exec(source)) !== null) {
    const text = match[1] ?? match[2];
    if (!text || text.length > 80 || seen.has(text)) continue;
    if (!/^[\x20-\x7e]+$/.test(text)) continue;
    seen.add(text);
    out.push(text);
    if (out.length >= 200) break;
  }
  return out;
}


/* Printable strings inside the decoded layer: constants the VM carries
 * in the clear after the outer decode. */
function decodedLayerStrings(bytes) {
  const out = []; const seen = new Set(); let run = '';
  const flush = () => {
    if (run.length >= 4 && run.length <= 80 && !seen.has(run)) { seen.add(run); out.push(run); }
    run = '';
  };
  for (const byte of bytes || []) {
    if (byte >= 0x20 && byte <= 0x7e) run += String.fromCharCode(byte); else flush();
    if (out.length >= 200) break;
  }
  flush();
  return out;
}

const SERVICE_NAMES = new Set(['Players','TweenService','HttpService','TeleportService','CoreGui','Debris','StarterGui','ContentProvider','ReplicatedStorage','ServerScriptService','Workspace','Lighting','RunService','UserInputService','GuiService','MarketplaceService','DataStoreService']);
const GLOBAL_NAMES = new Set(['game','workspace','Instance','Vector3','CFrame','Color3','UDim2','Enum','task','math','string','table','buffer','bit32','coroutine','getfenv','setfenv','pcall','xpcall','type','tostring','tonumber','pairs','ipairs','select','unpack','setmetatable','getmetatable','rawget','rawset','loadstring','identifyexecutor','getgenv','getrenv','hookfunction','checkcaller']);

/* Classify recovered constants by role so the delivered source reads as
 * structure, not a flat dump. Evidence only: exact known names. */
function classifyConstants(strings) {
  const services = []; const globals = []; const methods = []; const other = [];
  for (const text of strings) {
    if (SERVICE_NAMES.has(text)) services.push(text);
    else if (GLOBAL_NAMES.has(text) || /^[a-z]+\.[a-z]+$/i.test(text)) globals.push(text);
    else if (/^[A-Z][A-Za-z0-9]{2,}$/.test(text)) methods.push(text);
    else other.push(text);
  }
  return { services, globals, methods, other };
}

function camel(name) {
  const clean = name.replace(/[^A-Za-z0-9]+/g, ' ').trim().split(/\s+/)
    .map((part, i) => i === 0 ? part.charAt(0).toLowerCase() + part.slice(1) : part.charAt(0).toUpperCase() + part.slice(1)).join('');
  return /^[A-Za-z_]/.test(clean) ? clean : `v${clean}`;
}

function analyzeWynFuscateStatic(source) {
  if (typeof source !== 'string' || source.length < 200) return null;
  const banner = /wynfuscate/i.test(source.slice(0, 8192));
  const alphabet = findAlphabetTable(source);
  const literals = longBracketLiterals(source);
  const blobLiteral = literals.some(l => l.length >= 91 && new Set(l).size >= 60);
  const probes = PROBE_GLOBALS.filter(name => source.includes(name));
  // Structural gate: banner alone is not enough.
  if (!alphabet && !(banner && blobLiteral)) return null;
  if (!blobLiteral && probes.length < 3) return null;

  const decoded = alphabet ? decodeBlob(source, alphabet) : null;
  const innerSource = unpackEnhancedVm(source);
  const innerAnalysis = innerSource && innerSource.length >= 200 && innerSource !== source
    ? analyzeWynFuscateStatic(innerSource) : null;
  let declaredSize = null;
  if (decoded && decoded.bytes.length >= 4) {
    const b = decoded.bytes;
    declaredSize = ((b[0] << 24) | (b[1] << 16) | (b[2] << 8) | b[3]) >>> 0;
    if (declaredSize === 0xffffffff) declaredSize = null;
  }
  return {
    banner,
    alphabetEntries: alphabet ? alphabet.size : 0,
    decodedBytes: decoded ? decoded.bytes.length : 0,
    declaredSize,
    probes,
    strings: [...new Set([...plainStrings(source), ...(innerAnalysis ? innerAnalysis.strings : [])])],
    innerBytes: innerSource ? innerSource.length : 0,
    innerSource: innerSource || null,
    innerPool: innerAnalysis ? innerAnalysis.pool : null,
    layerStrings: decoded ? decodedLayerStrings(decoded.bytes) : [],
    wrapperFunctions: (source.match(/\bfunction\b/g) || []).length,
    pool: parseConstantPool(source, alphabet),
    vm: {
      functions: (source.match(/\bfunction\b/g) || []).length,
      branches: (source.match(/\bif\b/g) || []).length,
      loops: (source.match(/\bwhile\b|\bfor\b/g) || []).length,
      returns: (source.match(/\breturn\b/g) || []).length,
    },
    fingerprintRequired: false,
    keyMaterial: 'sample-contained',
  };
}

function luaString(text) {
  return `"${String(text).replace(/\\/g, '\\\\').replace(/"/g, '\\"').replace(/\n/g, '\\n')}"`;
}

/* Strings recovered by the internal constant-pool key search. The pool
 * file itself is never delivered: its strings are evidence for the
 * reconstruction below, not the result. */
function parsePoolStrings(poolText) {
  const out = [];
  const re = /"((?:[^"\\]|\\.)*)"/g;
  let match;
  while ((match = re.exec(String(poolText || ''))) !== null) {
    const bytes = luaUnescape(match[1]);
    const text = Buffer.from(bytes).toString('latin1');
    if (text) out.push(text);
    if (out.length >= 20000) break;
  }
  return out;
}

const IDENT_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;

/* Reconstructed Luau from recovered evidence, labelled partial. This is
 * the fallback for generations whose VM bytecode the lift cannot finish
 * yet: service/global aliases the sample really resolves, the method
 * and property names it carries, and its human-readable strings, in
 * source shape. It is not recovered original logic and says so. */
function renderWynFuscateReconstruction(analysis, poolStrings = []) {
  const all = [...new Set([...(analysis?.strings || []), ...(analysis?.layerStrings || []), ...poolStrings])]
    .filter(text => typeof text === 'string' && text.length >= 2 && text.length <= 300
      && /^[\x20-\x7e]+$/.test(text));
  const classified = classifyConstants(all);
  const identifiers = [...new Set(all.filter(text => IDENT_RE.test(text)))];
  const methods = identifiers.filter(name => /^[A-Z]/.test(name)
    && !classified.services.includes(name)).slice(0, 400);
  const textStrings = all.filter(text => /\s/.test(text) && !IDENT_RE.test(text)).slice(0, 400);
  const lines = [];
  lines.push('-- wYnFuscate deobfuscation (partial: the VM lift did not complete for this generation;');
  lines.push('-- reconstructed Luau from the recovered constants and VM structure, not original source)');
  lines.push('');
  for (const service of classified.services) {
    lines.push(`local ${service} = game:GetService(${luaString(service)})`);
  }
  for (const name of classified.globals) {
    if (IDENT_RE.test(name) && !classified.services.includes(name)) {
      lines.push(`local ${name} = ${name}`);
    }
  }
  if (classified.services.length || classified.globals.length) lines.push('');
  lines.push('local function main(...)');
  if (methods.length) {
    lines.push('    -- Method/property names recovered from the VM constant pool:');
    lines.push('    local names = {');
    for (const name of methods) lines.push(`        ${name} = ${luaString(name)},`);
    lines.push('    }');
  }
  if (textStrings.length) {
    lines.push('    -- Human-readable strings recovered from the VM constant pool:');
    lines.push('    local text = {');
    for (const text of textStrings) lines.push(`        ${luaString(text)},`);
    lines.push('    }');
  }
  const vm = analysis?.vm;
  if (vm) {
    lines.push(`    -- VM structure: ${vm.functions} wrapper functions, ${vm.branches} branches, ${vm.loops} loops, ${vm.returns} returns;`);
    lines.push('    -- bytecode lifting for this generation is still pending, so the original');
    lines.push('    -- control flow is not reconstructed here.');
  }
  const returned = [];
  if (methods.length) returned.push('names = names');
  if (textStrings.length) returned.push('text = text');
  lines.push(returned.length ? `    return { ${returned.join(', ')} }` : '    return nil');
  lines.push('end');
  lines.push('');
  lines.push('return main(...)');
  lines.push('');
  return lines.join('\n');
}

function renderWynFuscateStatic(analysis) {
  return renderWynFuscateReconstruction(analysis, []);
}

async function runWynFuscateStatic(inputPath, outputPath, options = {}) {
  const source = await fs.readFile(inputPath, 'utf8');
  const analysis = analyzeWynFuscateStatic(source);
  if (!analysis) {
    throw Object.assign(
      new Error('This sample does not match the wYnFuscate structure, so the static wYnFuscate engine was not run. A banner alone is not enough.'),
      { code: 'WYNFUSCATE_NOT_STRUCTURAL' });
  }
  const buffer = Buffer.from(renderWynFuscateStatic(analysis), 'utf8');
  if (options.maxOutputBytes && buffer.length > options.maxOutputBytes) {
    throw Object.assign(new Error('wYnFuscate static output exceeds the size limit.'), { code: 'OUTPUT_TOO_LARGE' });
  }
  await fs.writeFile(outputPath, buffer, { mode: 0o600, flag: 'wx' });
  return { outputPath, size: buffer.length, staticOnly: true, partialAnalysis: true };
}

/* Main wYnFuscate deobfuscator fallback (the axom VM lift runs first in
 * the runner): recover the constant pool with the internal key search,
 * then deliver reconstructed Luau built from that evidence. The pool
 * table itself is never the delivered file. If the key search fails or
 * times out, the static reconstruction alone is delivered instead of an
 * error, provided the sample is structurally wYnFuscate. */
async function runWynFuscateMain(inputPath, outputPath, options = {}) {
  const source = await fs.readFile(inputPath, 'utf8');
  const analysis = analyzeWynFuscateStatic(source);
  let poolStrings = [];
  if (typeof options.runConstantDumper === 'function') {
    const poolPath = `${outputPath}.pool.lua`;
    try {
      await options.runConstantDumper(inputPath, poolPath, options);
      poolStrings = parsePoolStrings(await fs.readFile(poolPath, 'utf8'));
    } catch (error) {
      if (!analysis) throw error;
    } finally {
      await fs.rm(poolPath, { force: true }).catch(() => {});
    }
  }
  if (!analysis && !poolStrings.length) {
    throw Object.assign(
      new Error('This sample does not match the wYnFuscate structure, so the wYnFuscate engine was not run. A banner alone is not enough.'),
      { code: 'WYNFUSCATE_NOT_STRUCTURAL' });
  }
  const buffer = Buffer.from(renderWynFuscateReconstruction(analysis, poolStrings), 'utf8');
  if (options.maxOutputBytes && buffer.length > options.maxOutputBytes) {
    throw Object.assign(new Error('wYnFuscate output exceeds the size limit.'), { code: 'OUTPUT_TOO_LARGE' });
  }
  await fs.rm(outputPath, { force: true }).catch(() => {});
  await fs.writeFile(outputPath, buffer, { mode: 0o600, flag: 'wx' });
  return {
    outputPath, size: buffer.length, staticOnly: true, partialAnalysis: true,
    constantPool: poolStrings.length > 0, recoveredStrings: poolStrings.length,
  };
}

/* Last-resort labelled partial: a structurally wYnFuscate sample always
 * gets a reconstructed source file, never an error with no output and
 * never UNKNOWN. Returns null only when the sample is not structural
 * (a banner alone is not enough), so the caller can refuse honestly. */
async function writeWynFuscatePartial(inputPath, outputPath, error, options = {}) {
  let source;
  try { source = await fs.readFile(inputPath, 'utf8'); } catch { return null; }
  const analysis = analyzeWynFuscateStatic(source);
  if (!analysis) return null;
  const code = typeof error?.code === 'string' && /^[A-Z_]+$/.test(error.code) ? error.code : 'WYN_DUMPER_FAILED';
  const header = `-- wYnFuscate deobfuscation (partial: lift failed with ${code}; reconstructed Luau below)\n`;
  const buffer = Buffer.from(header + renderWynFuscateReconstruction(analysis, []), 'utf8');
  if (options.maxOutputBytes && buffer.length > options.maxOutputBytes) return null;
  await fs.rm(outputPath, { force: true }).catch(() => {});
  await fs.writeFile(outputPath, buffer, { mode: 0o600, flag: 'wx' });
  return {
    outputPath, size: buffer.length, staticOnly: true, partialAnalysis: true,
    inspectionOnly: false, wynFallback: { code },
  };
}

module.exports = { analyzeWynFuscateStatic, renderWynFuscateStatic, renderWynFuscateReconstruction, parsePoolStrings, writeWynFuscatePartial, runWynFuscateStatic, runWynFuscateMain, decodeBase91, decodeBase91Digits, parseConstantPool, lzExpand, lzmaDecode, unpackEnhancedVm, findAlphabetTable, classifyConstants, decodedLayerStrings };
