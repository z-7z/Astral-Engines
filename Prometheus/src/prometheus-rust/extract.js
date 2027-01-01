'use strict';
/* Prometheus-Rust format decoder. Based on Prometheus by Elias Oelschner,
 * https://github.com/prometheus-lua/Prometheus (format analysis only;
 * no obfuscator code is included or executed). Static analysis only:
 * submitted samples are never executed by this module. */
/*
 * Static extractor for Prometheus-Rust (prostone4/Prometheus-Rust) output.
 *
 * NEVER executes the sample: it tokenizes/parses the source as text with a
 * small purpose-built Lua/Luau parser, evaluates only pure numeric
 * expressions (no eval/Function), decodes the ConstantArray pool
 * (rotate + mixed base64/base85), decrypts EncryptStrings entries, and
 * rebuilds the scattered VM proto shards into a table tree.
 *
 * Byte fidelity: Lua strings are byte strings. Every decoded/plain string
 * returned here (pool.decoded[], strings values, proto string constants)
 * is a latin1 string, i.e. charCode === byte value, so
 * Buffer.from(s, 'latin1') recovers the exact bytes. ASCII markers read
 * normally; UTF-8 text should be re-decoded by the consumer.
 *
 * Fail-closed: malformed/ambiguous structures produce named errors in
 * `errors` and the affected stage returns empty/null instead of guessing.
 */

const P45 = 35184372088832; // 2^45

/* ------------------------------------------------------------------ */
/* Tokenizer                                                           */
/* ------------------------------------------------------------------ */

function decodeShortStringBytes(body) {
  const out = [];
  let i = 0;
  const pushUtf8 = (ch) => {
    for (const b of Buffer.from(ch, 'utf8')) out.push(b);
  };
  while (i < body.length) {
    const c = body[i];
    if (c !== '\\') {
      const code = body.charCodeAt(i);
      if (code <= 0xff) out.push(code); else pushUtf8(c);
      i++;
      continue;
    }
    i++;
    if (i >= body.length) { out.push(0x5c); break; }
    const e = body[i];
    const simple = { a: 7, b: 8, f: 12, n: 10, r: 13, t: 9, v: 11, '\\': 92, '"': 34, "'": 39 };
    if (e in simple) { out.push(simple[e]); i++; continue; }
    if (e === '\n') { out.push(10); i++; continue; }
    if (e === '\r') { out.push(10); i++; if (body[i] === '\n') i++; continue; }
    if (e >= '0' && e <= '9') {
      let digits = '';
      while (i < body.length && digits.length < 3 && body[i] >= '0' && body[i] <= '9') digits += body[i++];
      out.push(parseInt(digits, 10) % 256);
      continue;
    }
    if (e === 'x') { // Luau \xXX
      const hex = body.slice(i + 1, i + 3);
      if (/^[0-9a-fA-F]{2}$/.test(hex)) { out.push(parseInt(hex, 16)); i += 3; continue; }
      out.push(0x78); i++; continue;
    }
    if (e === 'u' && body[i + 1] === '{') { // Luau \u{...}
      const close = body.indexOf('}', i + 2);
      if (close > 0) {
        const cp = parseInt(body.slice(i + 2, close), 16);
        if (Number.isFinite(cp)) pushUtf8(String.fromCodePoint(cp));
        i = close + 1; continue;
      }
      out.push(0x75); i++; continue;
    }
    if (e === 'z') { // skip following whitespace
      i++;
      while (i < body.length && /\s/.test(body[i])) i++;
      continue;
    }
    // Unknown escape: keep the escaped char itself (Lua would reject;
    // generated output does not produce these).
    const code = body.charCodeAt(i);
    if (code <= 0xff) out.push(code); else pushUtf8(e);
    i++;
  }
  return Buffer.from(out);
}

function parseNumberToken(raw) {
  const t = raw.replace(/_/g, '');
  if (/^0[xX]/.test(t)) {
    const m = /^0[xX]([0-9a-fA-F]*)(?:\.([0-9a-fA-F]*))?(?:[pP]([+-]?\d+))?$/.exec(t);
    if (!m) return NaN;
    let v = parseInt(m[1] || '0', 16);
    if (m[2]) v += parseInt(m[2], 16) / Math.pow(16, m[2].length);
    if (m[3]) v *= Math.pow(2, parseInt(m[3], 10));
    return v;
  }
  if (/^0[bB]/.test(t)) return parseInt(t.slice(2), 2);
  return Number(t);
}

const MULTI_SYMBOLS = ['...', '..=', '//=', '==', '~=', '<=', '>=', '..', '//', '<<', '>>', '::', '+=', '-=', '*=', '/=', '%=', '^='];
const SINGLE_SYMBOLS = new Set('+-*/%^#=<>(){}[];:,.|&~'.split(''));

function tokenize(src) {
  const tokens = [];
  const comments = [];
  let i = 0;
  const n = src.length;
  const fail = (msg) => { const e = new Error(msg); e.code = 'TOKENIZE_FAILED'; e.pos = i; throw e; };

  const longBracketLevel = (pos) => {
    // src[pos] === '['; returns level or -1
    let j = pos + 1;
    while (j < n && src[j] === '=') j++;
    return src[j] === '[' ? j - pos - 1 : -1;
  };
  const readLong = (pos, level) => {
    const close = ']' + '='.repeat(level) + ']';
    const start = pos + level + 2;
    const end = src.indexOf(close, start);
    if (end < 0) fail('unterminated long bracket');
    return { body: src.slice(start, end), next: end + close.length };
  };

  while (i < n) {
    const c = src[i];
    if (c === ' ' || c === '\t' || c === '\n' || c === '\r' || c === '\f' || c === '\v') { i++; continue; }

    if (c === '-' && src[i + 1] === '-') {
      const lvl = src[i + 2] === '[' ? longBracketLevel(i + 2) : -1;
      if (lvl >= 0) {
        const { body, next } = readLong(i + 2, lvl);
        comments.push(body);
        i = next;
      } else {
        let j = src.indexOf('\n', i);
        if (j < 0) j = n;
        comments.push(src.slice(i + 2, j));
        i = j;
      }
      continue;
    }

    if (c === '"' || c === "'") {
      let j = i + 1;
      let body = '';
      while (j < n && src[j] !== c) {
        if (src[j] === '\\') { body += src[j] + (src[j + 1] || ''); j += 2; }
        else if (src[j] === '\n') fail('unterminated string');
        else { body += src[j]; j++; }
      }
      if (j >= n) fail('unterminated string');
      tokens.push({ type: 'string', bytes: decodeShortStringBytes(body), pos: i });
      i = j + 1;
      continue;
    }

    if (c === '[') {
      const lvl = longBracketLevel(i);
      if (lvl >= 0) {
        const { body, next } = readLong(i, lvl);
        const text = body.startsWith('\n') ? body.slice(1) : body.startsWith('\r\n') ? body.slice(2) : body;
        tokens.push({ type: 'string', bytes: Buffer.from(text, 'latin1'), pos: i });
        i = next;
        continue;
      }
    }

    if (/[0-9]/.test(c) || (c === '.' && /[0-9]/.test(src[i + 1] || ''))) {
      let j = i;
      if (c === '0' && (src[j + 1] === 'x' || src[j + 1] === 'X')) {
        j += 2;
        while (j < n && /[0-9a-fA-F_]/.test(src[j])) j++;
        if (src[j] === '.' && src[j + 1] !== '.') { j++; while (j < n && /[0-9a-fA-F_]/.test(src[j])) j++; }
        if (src[j] === 'p' || src[j] === 'P') { j++; if (src[j] === '+' || src[j] === '-') j++; while (j < n && /[0-9]/.test(src[j])) j++; }
      } else if (c === '0' && (src[j + 1] === 'b' || src[j + 1] === 'B')) {
        j += 2;
        while (j < n && /[01_]/.test(src[j])) j++;
      } else {
        while (j < n && /[0-9_]/.test(src[j])) j++;
        if (src[j] === '.' && src[j + 1] !== '.') { j++; while (j < n && /[0-9_]/.test(src[j])) j++; }
        if (src[j] === 'e' || src[j] === 'E') {
          let k = j + 1;
          if (src[k] === '+' || src[k] === '-') k++;
          if (/[0-9]/.test(src[k] || '')) { j = k; while (j < n && /[0-9_]/.test(src[j])) j++; }
        }
      }
      const raw = src.slice(i, j);
      tokens.push({ type: 'number', value: parseNumberToken(raw), raw, pos: i });
      i = j;
      continue;
    }

    if (/[A-Za-z_]/.test(c)) {
      let j = i;
      while (j < n && /[A-Za-z0-9_]/.test(src[j])) j++;
      tokens.push({ type: 'name', value: src.slice(i, j), pos: i });
      i = j;
      continue;
    }

    let matched = null;
    for (const s of MULTI_SYMBOLS) if (src.startsWith(s, i)) { matched = s; break; }
    if (matched) { tokens.push({ type: 'symbol', value: matched, pos: i }); i += matched.length; continue; }
    if (SINGLE_SYMBOLS.has(c)) { tokens.push({ type: 'symbol', value: c, pos: i }); i++; continue; }
    fail(`unexpected character ${JSON.stringify(c)}`);
  }
  tokens.push({ type: 'eof', value: '<eof>', pos: n });
  return { tokens, comments };
}

/* ------------------------------------------------------------------ */
/* Parser (Lua 5.1 + common Luau surface syntax)                       */
/* ------------------------------------------------------------------ */

const BIN_PREC = {
  or: [1, 1], and: [2, 2],
  '<': [3, 3], '>': [3, 3], '<=': [3, 3], '>=': [3, 3], '~=': [3, 3], '==': [3, 3],
  '|': [4, 4], '~': [5, 5], '&': [6, 6], '<<': [7, 7], '>>': [7, 7],
  '..': [9, 8], '+': [10, 10], '-': [10, 10],
  '*': [11, 11], '/': [11, 11], '//': [11, 11], '%': [11, 11],
  '^': [14, 13],
};
const UNARY_PREC = 12;
const BLOCK_END = new Set(['end', 'else', 'elseif', 'until', '<eof>']);

class Parser {
  constructor(tokens) { this.toks = tokens; this.i = 0; }
  peek(k = 0) { return this.toks[Math.min(this.i + k, this.toks.length - 1)]; }
  next() { return this.toks[this.i++]; }
  is(value) { const t = this.peek(); return (t.type === 'name' || t.type === 'symbol') && t.value === value; }
  accept(value) { if (this.is(value)) { this.i++; return true; } return false; }
  expect(value) {
    if (!this.accept(value)) this.fail(`expected '${value}', got '${this.peek().value}'`);
  }
  fail(msg) { const e = new Error(`${msg} (at ${this.peek().pos})`); e.code = 'PARSE_FAILED'; throw e; }
  expectName() {
    const t = this.next();
    if (t.type !== 'name') this.fail(`expected name, got '${t.value}'`);
    return t.value;
  }

  parseChunk() {
    const body = this.parseBlock();
    if (this.peek().type !== 'eof') this.fail(`trailing token '${this.peek().value}'`);
    return { kind: 'Chunk', body };
  }

  parseBlock() {
    const statements = [];
    while (true) {
      const t = this.peek();
      if (t.type === 'eof' || (t.type === 'name' && BLOCK_END.has(t.value))) break;
      if (this.accept(';')) continue;
      const stmt = this.parseStatement();
      if (stmt) statements.push(stmt);
      if (stmt && stmt.kind === 'Return') { this.accept(';'); break; }
    }
    return { kind: 'Block', statements };
  }

  parseStatement() {
    if (this.accept('do')) {
      const body = this.parseBlock(); this.expect('end');
      return { kind: 'Do', body };
    }
    if (this.accept('while')) {
      const condition = this.parseExpr(); this.expect('do');
      const body = this.parseBlock(); this.expect('end');
      return { kind: 'While', condition, body };
    }
    if (this.accept('repeat')) {
      const body = this.parseBlock(); this.expect('until');
      const condition = this.parseExpr();
      return { kind: 'Repeat', body, condition };
    }
    if (this.accept('if')) {
      const clauses = [];
      const condition = this.parseExpr(); this.expect('then');
      clauses.push({ condition, body: this.parseBlock() });
      while (this.accept('elseif')) {
        const c = this.parseExpr(); this.expect('then');
        clauses.push({ condition: c, body: this.parseBlock() });
      }
      let elseBody = null;
      if (this.accept('else')) elseBody = this.parseBlock();
      this.expect('end');
      return { kind: 'If', clauses, elseBody };
    }
    if (this.accept('for')) {
      const first = this.expectName();
      if (this.accept('=')) {
        const start = this.parseExpr(); this.expect(',');
        const limit = this.parseExpr();
        const step = this.accept(',') ? this.parseExpr() : null;
        this.expect('do');
        const body = this.parseBlock(); this.expect('end');
        return { kind: 'NumericFor', variable: first, start, limit, step, body };
      }
      const variables = [first];
      while (this.accept(',')) variables.push(this.expectName());
      this.expect('in');
      const expressions = this.parseExprList();
      this.expect('do');
      const body = this.parseBlock(); this.expect('end');
      return { kind: 'GenericFor', variables, expressions, body };
    }
    if (this.accept('return')) {
      const t = this.peek();
      if (t.type === 'eof' || this.is(';') || (t.type === 'name' && BLOCK_END.has(t.value))) {
        return { kind: 'Return', expressions: [] };
      }
      return { kind: 'Return', expressions: this.parseExprList() };
    }
    if (this.accept('break')) return { kind: 'Break' };
    if (this.accept('continue')) return { kind: 'Continue' };
    if (this.accept('goto')) return { kind: 'Goto', label: this.expectName() };
    if (this.accept('::')) { const label = this.expectName(); this.expect('::'); return { kind: 'Label', label }; }
    if (this.is('local')) {
      this.next();
      if (this.accept('function')) {
        const name = this.expectName();
        const fn = this.parseFunctionBody(false);
        return { kind: 'LocalFunction', name, fn };
      }
      const names = [this.expectName()];
      this.skipAttribute();
      while (this.accept(',')) { names.push(this.expectName()); this.skipAttribute(); }
      const expressions = this.accept('=') ? this.parseExprList() : [];
      return { kind: 'LocalDeclaration', names, expressions };
    }
    if (this.is('function')) {
      this.next();
      let target = { kind: 'Name', name: this.expectName() };
      let method = null;
      while (this.accept('.')) {
        target = { kind: 'Index', base: target, index: { kind: 'String', bytes: Buffer.from(this.expectName()) }, dot: true };
      }
      if (this.accept(':')) method = this.expectName();
      const fn = this.parseFunctionBody(!!method);
      return { kind: 'FunctionDeclaration', target, method, fn };
    }
    // Assignment / compound assignment / call statement.
    const first = this.parseSuffixedExpr();
    if (this.is('=') || this.is(',')) {
      const targets = [first];
      while (this.accept(',')) targets.push(this.parseSuffixedExpr());
      this.expect('=');
      return { kind: 'Assignment', targets, expressions: this.parseExprList() };
    }
    const compound = ['+=', '-=', '*=', '/=', '%=', '^=', '..=', '//='].find((op) => this.is(op));
    if (compound) {
      this.next();
      return { kind: 'CompoundAssignment', op: compound.slice(0, -1), target: first, expression: this.parseExpr() };
    }
    if (first.kind === 'Call' || first.kind === 'MethodCall') {
      return { kind: 'CallStatement', expression: first };
    }
    this.fail(`unexpected statement starting with ${first.kind}`);
    return null;
  }

  skipAttribute() { // Luau local x <const>
    if (this.accept('<')) { this.expectName(); this.expect('>'); }
  }

  parseFunctionBody(isMethod) {
    this.expect('(');
    const params = isMethod ? ['self'] : [];
    let vararg = false;
    if (!this.is(')')) {
      while (true) {
        if (this.accept('...')) { vararg = true; break; }
        params.push(this.expectName());
        if (!this.accept(',')) break;
      }
    }
    this.expect(')');
    const body = this.parseBlock();
    this.expect('end');
    return { kind: 'Function', params, vararg, body };
  }

  parseExprList() {
    const list = [this.parseExpr()];
    while (this.accept(',')) list.push(this.parseExpr());
    return list;
  }

  parseExpr(limit = 0) {
    let left;
    const t = this.peek();
    if (this.is('not') || this.is('-') || this.is('#') || this.is('~')) {
      const op = this.next().value;
      left = { kind: 'Unary', op, arg: this.parseExpr(UNARY_PREC) };
    } else {
      left = this.parseSimpleExpr();
    }
    while (true) {
      const opTok = this.peek();
      const op = (opTok.type === 'name' || opTok.type === 'symbol') ? opTok.value : null;
      const prec = op ? BIN_PREC[op] : null;
      if (!prec || prec[0] <= limit) break;
      this.next();
      const right = this.parseExpr(prec[1]);
      left = { kind: 'Binary', op, left, right };
    }
    return left;
  }

  parseSimpleExpr() {
    const t = this.peek();
    if (t.type === 'number') { this.next(); return { kind: 'Number', value: t.value, raw: t.raw }; }
    if (t.type === 'string') { this.next(); return { kind: 'String', bytes: t.bytes }; }
    if (this.accept('nil')) return { kind: 'Nil' };
    if (this.accept('true')) return { kind: 'True' };
    if (this.accept('false')) return { kind: 'False' };
    if (this.accept('...')) return { kind: 'Vararg' };
    if (this.accept('function')) return this.parseFunctionBody(false);
    if (this.is('{')) return this.parseTable();
    return this.parseSuffixedExpr();
  }

  parseTable() {
    this.expect('{');
    const entries = [];
    while (!this.is('}')) {
      if (this.accept('[')) {
        const key = this.parseExpr();
        this.expect(']'); this.expect('=');
        entries.push({ key, value: this.parseExpr() });
      } else if (this.peek().type === 'name' && this.peek(1).type === 'symbol' && this.peek(1).value === '=') {
        const keyName = this.next().value;
        this.next();
        entries.push({ key: { kind: 'String', bytes: Buffer.from(keyName) }, value: this.parseExpr() });
      } else {
        entries.push({ key: null, value: this.parseExpr() });
      }
      if (!this.accept(',') && !this.accept(';')) break;
    }
    this.expect('}');
    return { kind: 'Table', entries };
  }

  parseCallArgs() {
    if (this.accept('(')) {
      const args = this.is(')') ? [] : this.parseExprList();
      this.expect(')');
      return args;
    }
    if (this.is('{')) return [this.parseTable()];
    const t = this.peek();
    if (t.type === 'string') { this.next(); return [{ kind: 'String', bytes: t.bytes }]; }
    this.fail('expected call arguments');
    return [];
  }

  parseSuffixedExpr() {
    let expr;
    if (this.accept('(')) {
      expr = this.parseExpr();
      this.expect(')');
    } else if (this.peek().type === 'name') {
      expr = { kind: 'Name', name: this.next().value };
    } else {
      this.fail(`expected expression, got '${this.peek().value}'`);
    }
    while (true) {
      if (this.accept('.')) {
        expr = { kind: 'Index', base: expr, index: { kind: 'String', bytes: Buffer.from(this.expectName()) }, dot: true };
      } else if (this.accept('[')) {
        const index = this.parseExpr();
        this.expect(']');
        expr = { kind: 'Index', base: expr, index, dot: false };
      } else if (this.accept(':')) {
        const method = this.expectName();
        expr = { kind: 'MethodCall', base: expr, method, args: this.parseCallArgs() };
      } else if (this.is('(') || this.is('{') || this.peek().type === 'string') {
        expr = { kind: 'Call', base: expr, args: this.parseCallArgs() };
      } else break;
    }
    return expr;
  }
}

function parseSource(src) {
  const { tokens, comments } = tokenize(src);
  const ast = new Parser(tokens).parseChunk();
  return { ast, tokens, comments };
}

/* ------------------------------------------------------------------ */
/* Safe constant numeric evaluation (NumbersToExpressions)             */
/* ------------------------------------------------------------------ */

function luaMod(a, b) {
  if (b === 0) return NaN;
  return a - Math.floor(a / b) * b;
}

// Returns a number for pure numeric expressions, null otherwise.
// Supports + - * / // % ^, unary -/+, parentheses (dropped by parser),
// hex/binary/scientific literals (already valued by the tokenizer).
function evalNumeric(node, depth = 0) {
  if (!node || depth > 64) return null;
  switch (node.kind) {
    case 'Number': return node.value;
    case 'Unary': {
      if (node.op !== '-' && node.op !== '+') return null;
      const v = evalNumeric(node.arg, depth + 1);
      return v === null ? null : (node.op === '-' ? -v : v);
    }
    case 'Binary': {
      if (!['+', '-', '*', '/', '//', '%', '^'].includes(node.op)) return null;
      const a = evalNumeric(node.left, depth + 1);
      const b = evalNumeric(node.right, depth + 1);
      if (a === null || b === null) return null;
      switch (node.op) {
        case '+': return a + b;
        case '-': return a - b;
        case '*': return a * b;
        case '/': return a / b;
        case '//': return Math.floor(a / b);
        case '%': return luaMod(a, b);
        case '^': return Math.pow(a, b);
        default: return null;
      }
    }
    default: return null;
  }
}

function evalInt(node) {
  const v = evalNumeric(node);
  return v !== null && Number.isFinite(v) && Number.isInteger(v) ? v : null;
}

/* ------------------------------------------------------------------ */
/* AST utilities                                                       */
/* ------------------------------------------------------------------ */

function walk(root, fn) {
  const stack = [root];
  const seen = new Set();
  while (stack.length) {
    const node = stack.pop();
    if (!node || typeof node !== 'object' || seen.has(node)) continue;
    seen.add(node);
    if (Buffer.isBuffer(node)) continue;
    if (Array.isArray(node)) { for (let i = node.length - 1; i >= 0; i--) stack.push(node[i]); continue; }
    if (typeof node.kind === 'string') fn(node);
    for (const key of Object.keys(node)) {
      if (key === 'bytes') continue;
      stack.push(node[key]);
    }
  }
}

function collect(root, kind) {
  const out = [];
  walk(root, (n) => { if (n.kind === kind) out.push(n); });
  return out;
}

const isName = (node, name) => !!node && node.kind === 'Name' && (name === undefined || node.name === name);
const stringText = (node) => (node && node.kind === 'String' ? node.bytes.toString('latin1') : null);

// All simple name bindings: local declarations, assignments, local
// functions. Flattened (state-machine) code keeps these as leaf
// assignments, so this works for Medium as well as Strong/Weak.
function collectBindings(ast) {
  const bindings = [];
  walk(ast, (node) => {
    if (node.kind === 'LocalDeclaration') {
      node.names.forEach((name, idx) => {
        if (node.expressions[idx]) bindings.push({ name, expr: node.expressions[idx], node });
      });
    } else if (node.kind === 'Assignment') {
      node.targets.forEach((target, idx) => {
        if (isName(target) && node.expressions[idx]) {
          bindings.push({ name: target.name, expr: node.expressions[idx], node });
        }
      });
    } else if (node.kind === 'LocalFunction') {
      bindings.push({ name: node.name, expr: node.fn, node });
    }
  });
  return bindings;
}

/* ------------------------------------------------------------------ */
/* Detection (fail-closed, structural)                                 */
/* ------------------------------------------------------------------ */

function isRecordTable(node) {
  if (!node || node.kind !== 'Table') return false;
  if (node.entries.length < 3 || node.entries.length > 4) return false;
  if (!node.entries.every((e) => e.key === null)) return false;
  const tableId = evalInt(node.entries[0].value);
  const key = evalInt(node.entries[1].value);
  if (tableId === null || tableId < 1 || key === null) return false;
  if (node.entries.length === 4 && evalInt(node.entries[3].value) !== 1) return false;
  return true;
}

// A rebuild(shards, count, root) call: 3..5 shard tables of records.
function findRebuildCalls(ast) {
  const candidates = [];
  for (const call of collect(ast, 'Call')) {
    if (call.args.length !== 3) continue;
    const [shards, countNode, rootNode] = call.args;
    if (!shards || shards.kind !== 'Table') continue;
    if (shards.entries.length < 3 || shards.entries.length > 5) continue;
    if (!shards.entries.every((e) => e.key === null && e.value.kind === 'Table')) continue;
    const count = evalInt(countNode);
    const rootId = evalInt(rootNode);
    if (count === null || rootId === null || count < 1 || rootId < 1 || rootId > count) continue;
    let records = 0;
    let valid = true;
    for (const shardEntry of shards.entries) {
      for (const recEntry of shardEntry.value.entries) {
        if (recEntry.key !== null || !isRecordTable(recEntry.value)) { valid = false; break; }
        const tableId = evalInt(recEntry.value.entries[0].value);
        if (tableId > count) { valid = false; break; }
        if (recEntry.value.entries.length === 4) {
          const refId = evalInt(recEntry.value.entries[2].value);
          if (refId === null || refId < 1 || refId > count) { valid = false; break; }
        }
        records++;
      }
      if (!valid) break;
    }
    if (valid && records >= 5) {
      candidates.push({ call, shards, count, rootId, records });
    }
  }
  candidates.sort((a, b) => b.records - a.records);
  return candidates;
}

// host_wrapper call shape: (function(prototypes, getfenv, _ENV, setfenv,
// unpack, error, getmetatable, setmetatable, select, newproxy, args,
// tonumber, ...) ... end)(rebuild(...), getfenv, getfenv() or _ENV,
// setfenv, unpack or table.unpack, error, ..., newproxy, {...}, tonumber, ...)
function hasHostWrapper(ast) {
  const wanted = ['getfenv', 'setfenv', 'error', 'getmetatable', 'setmetatable', 'select', 'newproxy', 'tonumber'];
  for (const call of collect(ast, 'Call')) {
    if (call.args.length < wanted.length + 2) continue;
    const directNames = call.args.filter((a) => isName(a)).map((a) => a.name);
    let idx = 0;
    for (const name of directNames) if (name === wanted[idx]) idx++;
    if (idx < wanted.length) continue;
    let hasEnv = false;
    walk(call.args, (n) => { if (isName(n, '_ENV')) hasEnv = true; });
    if (hasEnv) return true;
  }
  return false;
}

/* ------------------------------------------------------------------ */
/* ConstantArray pool                                                  */
/* ------------------------------------------------------------------ */

function findLookupTables(ast, errors) {
  const bySize = new Map();
  for (const table of collect(ast, 'Table')) {
    if (table.entries.length !== 64 && table.entries.length !== 85) continue;
    const map = new Map();
    let ok = true;
    for (const entry of table.entries) {
      const key = stringText(entry.key);
      const value = evalInt(entry.value);
      if (key === null || key.length !== 1 || value === null) { ok = false; break; }
      if (map.has(key)) { ok = false; break; }
      map.set(key, value);
    }
    if (!ok) continue;
    const values = new Set(map.values());
    if (values.size !== table.entries.length) continue;
    if (Math.min(...values) !== 0 || Math.max(...values) !== table.entries.length - 1) continue;
    const size = table.entries.length;
    if (bySize.has(size)) {
      const prev = bySize.get(size);
      const same = [...map.entries()].every(([k, v]) => prev.get(k) === v);
      if (!same) errors.push({ code: 'LOOKUP_AMBIGUOUS', message: `two different ${size}-entry lookup tables` });
    } else {
      bySize.set(size, map);
    }
  }
  return bySize;
}

// Rotate loop: for i,v in ipairs({{1,len},{1,shift},{shift+1,len}}) do
//   while v[1]<v[2] do ARR[v[1]],ARR[v[2]],... = ... end end
function findRotate(ast) {
  const found = [];
  for (const loop of collect(ast, 'GenericFor')) {
    if (loop.expressions.length !== 1) continue;
    const call = loop.expressions[0];
    if (!call || call.kind !== 'Call' || !isName(call.base, 'ipairs') || call.args.length !== 1) continue;
    const triples = call.args[0];
    if (!triples || triples.kind !== 'Table' || triples.entries.length !== 3) continue;
    const pairs = [];
    let ok = true;
    for (const entry of triples.entries) {
      if (entry.key !== null || entry.value.kind !== 'Table' || entry.value.entries.length !== 2) { ok = false; break; }
      const a = evalInt(entry.value.entries[0].value);
      const b = evalInt(entry.value.entries[1].value);
      if (a === null || b === null) { ok = false; break; }
      pairs.push([a, b]);
    }
    if (!ok) continue;
    const [[a1, len], [a2, shift], [a3, len2]] = pairs;
    if (a1 !== 1 || a2 !== 1 || len !== len2 || a3 !== shift + 1) continue;
    if (len < 2 || shift < 1 || shift >= len) continue;
    // Array name: most common Index base inside the loop body, excluding
    // the loop variables themselves (i, v).
    const counts = new Map();
    walk(loop.body, (n) => {
      if (n.kind === 'Index' && isName(n.base) && !loop.variables.includes(n.base.name)) {
        counts.set(n.base.name, (counts.get(n.base.name) || 0) + 1);
      }
    });
    let arrName = null; let best = 0;
    for (const [name, c] of counts) if (c > best) { best = c; arrName = name; }
    found.push({ len, shift, arrName });
  }
  return found;
}

// Wrapper functions: function(x) return ARR[x+offset] end
// (body may be flattened into a state machine in Medium, so search for
// the return anywhere inside the function, excluding nested functions).
function findAllWrappers(ast, bindings) {
  const byArray = new Map(); // arrName -> Map(wrapperName -> offset)
  const visitFunction = (fn, name) => {
    if (!fn || fn.kind !== 'Function' || fn.params.length !== 1) return;
    const param = fn.params[0];
    const returns = [];
    const stack = [fn.body];
    const seen = new Set();
    while (stack.length) {
      const node = stack.pop();
      if (!node || typeof node !== 'object' || seen.has(node) || Buffer.isBuffer(node)) continue;
      seen.add(node);
      if (Array.isArray(node)) { stack.push(...node); continue; }
      if (node.kind === 'Function') continue; // nested function: not ours
      if (node.kind === 'Return') returns.push(node);
      for (const key of Object.keys(node)) if (key !== 'bytes') stack.push(node[key]);
    }
    for (const ret of returns) {
      for (const expr of ret.expressions) {
        if (!expr || expr.kind !== 'Index' || !isName(expr.base)) continue;
        const arrName = expr.base.name;
        const idx = expr.index;
        if (!idx || idx.kind !== 'Binary') continue;
        let offset = null;
        if (idx.op === '+') {
          if (isName(idx.left, param)) offset = evalInt(idx.right);
          else if (isName(idx.right, param)) offset = evalInt(idx.left);
        } else if (idx.op === '-' && isName(idx.left, param)) {
          const v = evalInt(idx.right);
          offset = v === null ? null : -v;
        }
        if (offset !== null && name) {
          if (!byArray.has(arrName)) byArray.set(arrName, new Map());
          byArray.get(arrName).set(name, offset);
        }
      }
    }
  };
  walk(ast, (node) => {
    if (node.kind === 'LocalFunction') visitFunction(node.fn, node.name);
  });
  for (const binding of bindings) {
    if (binding.expr && binding.expr.kind === 'Function') visitFunction(binding.expr, binding.name);
  }
  return byArray;
}

function isPoolTable(table) {
  if (!table || table.kind !== 'Table' || table.entries.length === 0) return false;
  return table.entries.every((entry) => {
    if (entry.key !== null) return false;
    const v = entry.value;
    return v.kind === 'String' || v.kind === 'True' || v.kind === 'False' || v.kind === 'Nil'
      || evalNumeric(v) !== null;
  });
}

function decodeBase64Body(body, lookup) {
  // Strict validation, then decode exactly like the emitted decoder.
  if (body.length % 4 !== 0) return null;
  let pad = 0;
  for (let i = 0; i < body.length; i++) {
    const ch = body[i];
    if (ch === '=') { pad++; if (pad > 2) return null; }
    else if (pad > 0 || !lookup.has(ch)) return null;
  }
  const out = [];
  let value = 0; let count = 0;
  for (let i = 0; i < body.length; i++) {
    const ch = body[i];
    if (ch === '=') {
      out.push(Math.floor(value / 65536) % 256);
      if (body[i + 1] !== '=') out.push(Math.floor((value % 65536) / 256) % 256);
      break;
    }
    value += lookup.get(ch) * Math.pow(64, 3 - count);
    count++;
    if (count === 4) {
      out.push(Math.floor(value / 65536) % 256, Math.floor((value % 65536) / 256) % 256, value % 256);
      value = 0; count = 0;
    }
  }
  return Buffer.from(out);
}

function decodeBase85Body(body, lookup) {
  if (body.length % 5 === 1) return null;
  for (const ch of body) if (!lookup.has(ch)) return null;
  const out = [];
  for (let i = 0; i < body.length; i += 5) {
    const chunk = body.slice(i, i + 5);
    const count = chunk.length;
    if (count <= 1) return null;
    let value = 0;
    for (let j = 0; j < 5; j++) {
      const code = j < count ? lookup.get(chunk[j]) : 84;
      value = value * 85 + code;
    }
    if (count === 5 && value > 0xffffffff) return null;
    const bytes = [
      Math.floor(value / 16777216) % 256,
      Math.floor(value / 65536) % 256,
      Math.floor(value / 256) % 256,
      value % 256,
    ];
    out.push(...bytes.slice(0, count - 1));
  }
  return Buffer.from(out);
}

function extractPool(ast, bindings, errors) {
  const empty = {
    count: 0, decoded: [], shift: 0, offset: null, arrName: null,
    wrapperName: null, wrappers: new Map(), prefix64: null, prefix85: null,
    encoding: null,
  };
  const rotates = findRotate(ast);
  const lookups = findLookupTables(ast, errors);
  const lookup64 = lookups.get(64) || null;
  const lookup85 = lookups.get(85) || null;

  // Candidate pool tables from bindings, scored by structural references.
  const allWrappers = findAllWrappers(ast, bindings);
  const candidates = [];
  for (const binding of bindings) {
    if (!isPoolTable(binding.expr)) continue;
    let score = Math.min(binding.expr.entries.length, 20) / 20;
    if (rotates.some((r) => r.arrName === binding.name)) score += 10;
    const wrappers = allWrappers.get(binding.name) || new Map();
    if (wrappers.size > 0) score += 10;
    const stringEntries = binding.expr.entries.filter((e) => e.value.kind === 'String');
    if (stringEntries.length === binding.expr.entries.length && stringEntries.length > 1) {
      const prefixes = new Set(stringEntries.map((e) => e.value.bytes[0]));
      if (prefixes.size === 2) score += 5;
    }
    candidates.push({ name: binding.name, table: binding.expr, score, wrappers });
  }
  candidates.sort((a, b) => b.score - a.score);
  const best = candidates[0];
  if (!best || best.score < 10) {
    if (rotates.length > 0 || lookup64 || lookup85) {
      errors.push({ code: 'POOL_STRUCTURE_NOT_FOUND', message: 'rotate/lookup present but no pool table with wrapper/rotate reference' });
    }
    return empty;
  }
  if (candidates[1] && candidates[1].score === best.score && candidates[1].name !== best.name) {
    errors.push({ code: 'POOL_AMBIGUOUS', message: `pool candidates ${best.name} and ${candidates[1].name} tie` });
    return empty;
  }

  const rawEntries = best.table.entries.map((e) => e.value);
  const rotate = rotates.find((r) => r.arrName === best.name) || null;
  let shift = 0;
  if (rotate) {
    if (rotate.len !== rawEntries.length) {
      errors.push({ code: 'ROTATE_LENGTH_MISMATCH', message: `rotate len ${rotate.len} != pool entries ${rawEntries.length}` });
      return empty;
    }
    shift = rotate.shift;
  }
  // Logical order = rotate_right(shift) of the written array.
  const logical = shift === 0 ? rawEntries.slice()
    : rawEntries.slice(rawEntries.length - shift).concat(rawEntries.slice(0, rawEntries.length - shift));

  const wrappers = best.wrappers;
  let wrapperName = null;
  let offset = null;
  if (wrappers.size > 0) {
    // Primary wrapper = most called.
    const callCounts = new Map();
    for (const call of collect(ast, 'Call')) {
      if (isName(call.base) && wrappers.has(call.base.name)) {
        callCounts.set(call.base.name, (callCounts.get(call.base.name) || 0) + 1);
      }
    }
    wrapperName = [...wrappers.keys()].sort((a, b) => (callCounts.get(b) || 0) - (callCounts.get(a) || 0))[0];
    offset = wrappers.get(wrapperName);
  }

  // Decode entries.
  const scalarValue = (node) => {
    if (node.kind === 'True') return true;
    if (node.kind === 'False') return false;
    if (node.kind === 'Nil') return null;
    return evalNumeric(node);
  };
  const stringNodes = logical.filter((n) => n.kind === 'String');
  let encoding = 'none';
  let prefix64 = null;
  let prefix85 = null;
  const decodedByNode = new Map();

  if (lookup64 && lookup85 && stringNodes.length > 0) {
    encoding = 'mixed';
    const prefixes = [...new Set(stringNodes.map((n) => n.bytes[0]))];
    if (prefixes.length > 2) {
      errors.push({ code: 'POOL_PREFIX_INVALID', message: `${prefixes.length} distinct pool prefixes, expected 2` });
      return empty;
    }
    // Try each prefix->codec assignment; require a unique all-valid one.
    const assignments = prefixes.length === 2
      ? [{ p64: prefixes[0], p85: prefixes[1] }, { p64: prefixes[1], p85: prefixes[0] }]
      : [{ p64: prefixes[0], p85: null }, { p64: null, p85: prefixes[0] }];
    const validAssignments = [];
    for (const a of assignments) {
      const decoded = new Map();
      let ok = true;
      for (const node of stringNodes) {
        const body = node.bytes.slice(1).toString('latin1');
        const buf = node.bytes[0] === a.p64
          ? decodeBase64Body(body, lookup64)
          : decodeBase85Body(body, lookup85);
        if (buf === null) { ok = false; break; }
        decoded.set(node, buf.toString('latin1'));
      }
      if (ok) validAssignments.push({ ...a, decoded });
    }
    if (validAssignments.length !== 1) {
      errors.push({
        code: validAssignments.length === 0 ? 'POOL_DECODE_INVALID' : 'POOL_PREFIX_AMBIGUOUS',
        message: `${validAssignments.length} valid prefix assignments`,
      });
      return empty;
    }
    const chosen = validAssignments[0];
    prefix64 = chosen.p64 === null ? null : String.fromCharCode(chosen.p64);
    prefix85 = chosen.p85 === null ? null : String.fromCharCode(chosen.p85);
    for (const [node, text] of chosen.decoded) decodedByNode.set(node, text);
  } else if ((lookup64 || lookup85) && stringNodes.length > 0) {
    encoding = lookup64 ? 'base64' : 'base85';
    const lookup = lookup64 || lookup85;
    const decode = lookup64 ? decodeBase64Body : decodeBase85Body;
    for (const node of stringNodes) {
      const buf = decode(node.bytes.toString('latin1'), lookup);
      if (buf === null) {
        errors.push({ code: 'POOL_DECODE_INVALID', message: `${encoding} pool entry fails strict decode` });
        return empty;
      }
      decodedByNode.set(node, buf.toString('latin1'));
    }
  } else {
    for (const node of stringNodes) decodedByNode.set(node, node.bytes.toString('latin1'));
  }

  const decoded = logical.map((node) => (node.kind === 'String' ? decodedByNode.get(node) : scalarValue(node)));
  return {
    count: decoded.length, decoded, shift, offset, arrName: best.name,
    wrapperName, wrappers, prefix64, prefix85, encoding,
    lookup64Size: lookup64 ? lookup64.size : 0,
    lookup85Size: lookup85 ? lookup85.size : 0,
  };
}

/* ------------------------------------------------------------------ */
/* EncryptStrings                                                      */
/* ------------------------------------------------------------------ */

// STRINGS[DECRYPT(cipher, seed)] occurrences, grouped by (strings, decrypt)
// names; the real pair dominates. Cipher may be a string literal, a pool
// wrapper call, or a direct pool index.
function findDecryptCalls(ast, pool) {
  const groups = new Map();
  for (const node of collect(ast, 'Index')) {
    if (!isName(node.base)) continue;
    const call = node.index;
    if (!call || call.kind !== 'Call' || !isName(call.base) || call.args.length !== 2) continue;
    const seed = evalInt(call.args[1]);
    if (seed === null || seed < 0 || seed > P45) continue;
    const cipher = call.args[0];
    const cipherShapeOk = cipher.kind === 'String'
      || (cipher.kind === 'Call' && isName(cipher.base) && pool.wrappers.has(cipher.base.name)
        && cipher.args.length === 1 && evalInt(cipher.args[0]) !== null)
      || (cipher.kind === 'Index' && isName(cipher.base, pool.arrName) && evalInt(cipher.index) !== null);
    if (!cipherShapeOk) continue;
    const key = `${node.base.name}\0${call.base.name}`;
    if (!groups.has(key)) {
      groups.set(key, { stringsName: node.base.name, decryptName: call.base.name, calls: [] });
    }
    groups.get(key).calls.push({ node, call, cipher, seed });
  }
  const sorted = [...groups.values()].sort((a, b) => b.calls.length - a.calls.length);
  return sorted[0] || null;
}

function resolvePoolReference(node, pool) {
  // Wrapper call WRAPPER(index - offset) or direct ARR[index].
  let index = null;
  if (node && node.kind === 'Call' && isName(node.base) && pool.wrappers.has(node.base.name)
      && node.args.length === 1) {
    const arg = evalInt(node.args[0]);
    if (arg !== null) index = arg + pool.wrappers.get(node.base.name);
  } else if (node && node.kind === 'Index' && pool.arrName && isName(node.base, pool.arrName)) {
    index = evalInt(node.index);
  }
  if (index === null || index < 1 || index > pool.count) return undefined;
  return pool.decoded[index - 1];
}

function cipherBytes(node, pool) {
  if (node.kind === 'String') return node.bytes;
  const value = resolvePoolReference(node, pool);
  if (typeof value !== 'string') return null;
  return Buffer.from(value, 'latin1');
}

function isPrimitiveRoot257(g) {
  if (!Number.isInteger(g) || g < 2 || g > 256) return false;
  let v = 1;
  for (let i = 1; i <= 256; i++) {
    v = (v * g) % 257;
    if (v === 1) return i === 256;
  }
  return false;
}

// Keys from the decryptor block structure (names are mangled, and in
// Medium the block is flattened, but assignment shapes survive):
//   state45 = (state45 * MUL45 + ADD45) % 35184372088832
//   state8  = state8 * MUL8 % 257
//   prevVal = SECRET8 ; prevVal = (byte(..) + next() + prevVal) % 256
// Bindings inside one scope, not descending into nested functions.
// Mangled names are reused across scopes, so secret8 must be matched
// within the DECRYPT function that contains the prevVal update.
function collectScopedBindings(scope) {
  const bindings = [];
  const stack = [scope.body || scope];
  const seen = new Set();
  while (stack.length) {
    const node = stack.pop();
    if (!node || typeof node !== 'object' || seen.has(node) || Buffer.isBuffer(node)) continue;
    seen.add(node);
    if (Array.isArray(node)) { stack.push(...node); continue; }
    if (node.kind === 'Function') continue;
    if (node.kind === 'LocalDeclaration') {
      node.names.forEach((name, idx) => {
        if (node.expressions[idx]) bindings.push({ name, expr: node.expressions[idx] });
      });
    } else if (node.kind === 'Assignment') {
      node.targets.forEach((target, idx) => {
        if (isName(target) && node.expressions[idx]) {
          bindings.push({ name: target.name, expr: node.expressions[idx] });
        }
      });
    }
    for (const key of Object.keys(node)) if (key !== 'bytes') stack.push(node[key]);
  }
  return bindings;
}

function findSecret8(ast) {
  const secrets = new Set();
  const scopes = [ast, ...collect(ast, 'Function')];
  for (const scope of scopes) {
    const bindings = collectScopedBindings(scope);
    for (const { name, expr } of bindings) {
      if (!expr || expr.kind !== 'Binary' || expr.op !== '%') continue;
      if (evalNumeric(expr.right) !== 256) continue;
      if (expr.left.kind !== 'Binary' || expr.left.op !== '+') continue;
      const sides = [expr.left.left, expr.left.right];
      const hasPrev = sides.some((s) => isName(s, name));
      const hasCallSum = sides.some((s) => s.kind === 'Binary' && s.op === '+'
        && s.left.kind === 'Call' && s.right.kind === 'Call');
      if (!hasPrev || !hasCallSum) continue;
      const inits = new Set();
      for (const b of bindings) {
        if (b.name !== name) continue;
        const v = evalInt(b.expr);
        if (v !== null && v >= 0 && v <= 255) inits.add(v);
      }
      if (inits.size === 1) secrets.add([...inits][0]);
    }
  }
  return secrets.size === 1 ? [...secrets][0] : null;
}

function extractEncryptKeys(ast, bindings, errors) {
  let mul45 = null; let add45 = null; let mul8 = null;
  const secret8 = findSecret8(ast);

  for (const { name, expr } of bindings) {
    if (!expr || expr.kind !== 'Binary' || expr.op !== '%') continue;
    const modulus = evalNumeric(expr.right);
    if (modulus === P45 && expr.left.kind === 'Binary' && expr.left.op === '+') {
      for (const [mulSide, addSide] of [[expr.left.left, expr.left.right], [expr.left.right, expr.left.left]]) {
        if (mulSide.kind !== 'Binary' || mulSide.op !== '*') continue;
        const factor = isName(mulSide.left, name) ? evalInt(mulSide.right)
          : isName(mulSide.right, name) ? evalInt(mulSide.left) : null;
        const add = evalInt(addSide);
        if (factor !== null && add !== null) { mul45 = factor; add45 = add; }
      }
    }
    if (modulus === 257 && expr.left.kind === 'Binary' && expr.left.op === '*') {
      const factor = isName(expr.left.left, name) ? evalInt(expr.left.right)
        : isName(expr.left.right, name) ? evalInt(expr.left.left) : null;
      if (factor !== null) mul8 = factor;
    }
  }

  const missing = [];
  if (mul45 === null) missing.push('mul45');
  if (add45 === null) missing.push('add45');
  if (mul8 === null) missing.push('mul8');
  if (secret8 === null) missing.push('secret8');
  if (missing.length > 0) {
    errors.push({ code: 'ENCRYPT_KEYS_NOT_FOUND', message: `missing ${missing.join(', ')}` });
    return null;
  }
  const valid = mul45 >= 1 && mul45 <= 253 && mul45 % 4 === 1
    && add45 >= 1 && add45 < P45 && add45 % 2 === 1
    && isPrimitiveRoot257(mul8)
    && secret8 >= 0 && secret8 <= 255;
  if (!valid) {
    errors.push({
      code: 'ENCRYPT_KEYS_INVALID',
      message: `mul45=${mul45} add45=${add45} mul8=${mul8} secret8=${secret8}`,
    });
    return null;
  }
  return { mul45, add45, mul8, secret8 };
}

function decryptString(cipher, seed, keys) {
  let state45 = seed % P45;
  let state8 = (seed % 255) + 2;
  let prev = keys.secret8;
  let buf = [];
  const nextByte = () => {
    if (buf.length === 0) {
      state45 = (state45 * keys.mul45 + keys.add45) % P45;
      do { state8 = (state8 * keys.mul8) % 257; } while (state8 === 1);
      const r = state8 % 32;
      const shift = 13 - (state8 - r) / 32;
      const n = (Math.floor(state45 / Math.pow(2, shift)) % 4294967296) / Math.pow(2, r);
      const rnd = Math.floor((n % 1) * 4294967296) + Math.floor(n);
      const low = rnd % 65536;
      const high = (rnd - low) / 65536;
      buf = [low % 256, (low - (low % 256)) / 256, high % 256, (high - (high % 256)) / 256];
    }
    return buf.pop();
  };
  const out = Buffer.alloc(cipher.length);
  for (let i = 0; i < cipher.length; i++) {
    prev = (cipher[i] + nextByte() + prev) % 256;
    out[i] = prev;
  }
  return out.toString('latin1');
}

function extractStrings(ast, bindings, pool, errors) {
  const strings = new Map();
  const group = findDecryptCalls(ast, pool);
  if (!group) return { strings, group: null, keys: null };
  const keys = extractEncryptKeys(ast, bindings, errors);
  if (!keys) return { strings, group, keys: null };
  const cipherBySeed = new Map();
  for (const { cipher, seed } of group.calls) {
    const bytes = cipherBytes(cipher, pool);
    if (bytes === null) {
      errors.push({ code: 'DECRYPT_CIPHER_UNRESOLVED', message: `seed ${seed}` });
      continue;
    }
    const fingerprint = bytes.toString('latin1');
    if (cipherBySeed.has(seed) && cipherBySeed.get(seed) !== fingerprint) {
      errors.push({ code: 'SEED_COLLISION', message: `seed ${seed} with two different ciphers` });
      strings.delete(seed);
      continue;
    }
    cipherBySeed.set(seed, fingerprint);
    strings.set(seed, decryptString(bytes, seed, keys));
  }
  return { strings, group, keys };
}

/* ------------------------------------------------------------------ */
/* Shard rebuild                                                       */
/* ------------------------------------------------------------------ */

function makeValueResolver(pool, strings, group) {
  const unresolved = { ok: false, value: undefined };
  const resolve = (node) => {
    if (!node) return unresolved;
    switch (node.kind) {
      case 'String': return { ok: true, value: node.bytes.toString('latin1') };
      case 'True': return { ok: true, value: true };
      case 'False': return { ok: true, value: false };
      case 'Nil': return { ok: true, value: null };
      default: break;
    }
    const num = evalNumeric(node);
    if (num !== null) return { ok: true, value: num };
    // STRINGS[DECRYPT(cipher, seed)]
    if (group && node.kind === 'Index' && isName(node.base, group.stringsName)
        && node.index.kind === 'Call' && isName(node.index.base, group.decryptName)
        && node.index.args.length === 2) {
      const seed = evalInt(node.index.args[1]);
      if (seed !== null && strings.has(seed)) return { ok: true, value: strings.get(seed) };
      return unresolved;
    }
    const poolValue = resolvePoolReference(node, pool);
    if (poolValue !== undefined) return { ok: true, value: poolValue };
    return unresolved;
  };
  return resolve;
}

function rebuildProto(candidate, resolveValue, errors) {
  const tables = [];
  for (let i = 0; i <= candidate.count; i++) tables.push({});
  const seen = new Set();
  let unresolvedCount = 0;
  for (const shardEntry of candidate.shards.entries) {
    for (const recEntry of shardEntry.value.entries) {
      const [idNode, keyNode, valueNode, refNode] = recEntry.value.entries.map((e) => e.value);
      const tableId = evalInt(idNode);
      const key = evalInt(keyNode);
      const slot = `${tableId}:${key}`;
      if (seen.has(slot)) {
        errors.push({ code: 'SHARD_DUPLICATE_RECORD', message: slot });
        return { proto: null, unresolvedCount };
      }
      seen.add(slot);
      if (refNode !== undefined) {
        const refId = evalInt(valueNode);
        tables[tableId][key] = tables[refId];
      } else {
        const resolved = resolveValue(valueNode);
        if (!resolved.ok) { unresolvedCount++; continue; }
        tables[tableId][key] = resolved.value;
      }
    }
  }
  if (unresolvedCount > 0) {
    errors.push({
      code: 'SHARD_VALUE_UNRESOLVED',
      message: `${unresolvedCount} shard value(s) could not be resolved statically`,
    });
    return { proto: null, unresolvedCount };
  }
  const root = tables[candidate.rootId];
  if (!root || typeof root[1] !== 'object' || root[1] === null) {
    errors.push({ code: 'PROTO_ROOT_INVALID', message: 'root[1] is not a proto table' });
    return { proto: null, unresolvedCount };
  }
  return { proto: root, unresolvedCount };
}

// Heuristic shape of the root proto (field keys are randomized per file;
// naming them needs the runtime dispatch, a later stage). Candidates are
// labeled as such.
function protoShape(proto) {
  if (!proto || typeof proto[1] !== 'object' || proto[1] === null) return null;
  const rootProto = proto[1];
  const fieldKeys = Object.keys(rootProto).map(Number).sort((a, b) => a - b);
  let code = null; let constants = null; let children = null;
  const numericLists = {};
  const scalarFields = {};
  const isTable = (v) => typeof v === 'object' && v !== null;
  const entriesOf = (t) => Object.entries(t);
  const isInstruction = (v) => isTable(v)
    && Object.keys(v).every((k) => { const n = Number(k); return n >= 1 && n <= 5; })
    && Object.values(v).some((x) => typeof x === 'number');
  const isProtoLike = (v) => isTable(v) && Object.values(v).some((field) => isTable(field)
    && Object.values(field).length > 0 && Object.values(field).every(isInstruction));
  for (const [key, value] of entriesOf(rootProto)) {
    if (!isTable(value)) { scalarFields[key] = value; continue; }
    const values = Object.values(value);
    if (values.length > 0 && values.every(isInstruction)) {
      if (!code || values.length > code.length) code = { key: Number(key), length: values.length };
    } else if (values.length > 0 && values.every(isProtoLike)) {
      if (!children || values.length > children.length) children = { key: Number(key), length: values.length };
    } else if (values.every((v) => !isTable(v))) {
      if (values.every((v) => typeof v === 'number')) numericLists[key] = values.length;
      const hasString = values.some((v) => typeof v === 'string');
      const score = values.length + (hasString ? 10000 : 0);
      if (!constants || score > constants.score) {
        constants = { key: Number(key), length: values.length, hasString, score };
      }
    }
  }
  if (constants) delete constants.score;
  return {
    fieldKeys,
    codeCandidate: code,
    constantsCandidate: constants,
    childrenCandidate: children,
    childrenCount: children ? children.length : 0,
    numericLists,
    scalarFields,
  };
}

/* ------------------------------------------------------------------ */
/* Main entry                                                          */
/* ------------------------------------------------------------------ */

function extractPrometheusRust(source) {
  const errors = [];
  let src = Buffer.isBuffer(source) ? source.toString('latin1') : String(source ?? '');
  if (src.charCodeAt(0) === 0xfeff) src = src.slice(1);
  if (src.startsWith('#!')) src = src.replace(/^#![^\n]*/, '');
  const result = {
    detected: false,
    detection: { leakD: false, rebuildHost: false, rebuildShards: false, lineMap: false, banner: false },
    pool: { count: 0, decoded: [], shift: 0, offset: null, arrName: null, wrapperName: null, prefix64: null, prefix85: null, encoding: null, wrappers: {} },
    strings: new Map(),
    proto: null,
    stats: { sourceBytes: Buffer.byteLength(src, 'latin1') },
    errors,
  };

  let parsed = null;
  let tokens = [];
  let comments = [];
  try {
    const tk = tokenize(src);
    tokens = tk.tokens;
    comments = tk.comments;
    parsed = new Parser(tokens).parseChunk();
  } catch (err) {
    errors.push({ code: err.code || 'PARSE_FAILED', message: err.message });
  }

  result.detection.banner = comments.some((c) => /PrometheusRust/.test(c));
  // Detection mirrors the bot-side prometheusRustEvidence thresholds
  // (DiscordBot/src/detect.js, ZigZagV2/src/detector.js) so routing and
  // engine agree: a banner, a lone __leakD_* mention, a malformed or
  // trivial line-map, or a pool alone never detects.
  const tokenMass = tokens.reduce((sum, t) => sum
    + (t.type === 'string' ? 2 : String(t.value ?? '').length), 0);
  const lineMapMatch = /(?:^|\r*\n)[ \t]*--!prom-line-map[ \t]+(\d+[ \t]*:[ \t]*\d+(?:[ \t]*,[ \t]*\d+[ \t]*:[ \t]*\d+)*)[ \t]*(?:\r*\n[ \t]*(?:--[^\r\n]*)?)*\r*$/.exec(src);
  if (lineMapMatch) {
    const pairs = lineMapMatch[1].split(',').map((pair) => pair.split(':').map((v) => Number(v.trim())));
    const monotonic = pairs.every(([out, srcLine], idx) => out >= 1 && srcLine >= 1
      && (idx === 0 || out > pairs[idx - 1][0]));
    result.detection.lineMap = monotonic && ((pairs.length >= 3 && tokenMass >= 40)
      || (pairs.length === 2 && tokenMass >= 120)
      || (pairs.length === 1 && tokenMass >= 1024));
  }
  const leakNames = tokens.filter((t) => t.type === 'name'
    && (t.value === '__leakD_line_state' || t.value === '__leakD_map_error'));
  const assignsGlobal = (name, nextValue) => tokens.some((t, idx) => t.type === 'name'
    && t.value === name && tokens[idx + 1]?.value === '='
    && (nextValue === undefined || tokens[idx + 2]?.value === nextValue
      || (tokens[idx + 2]?.value === '(' && tokens[idx + 3]?.value === nextValue)));
  result.detection.leakD = leakNames.length >= 3 && tokenMass >= 4096
    && assignsGlobal('__leakD_line_state')
    && assignsGlobal('__leakD_map_error', 'function');

  let rebuildCandidates = [];
  if (parsed) {
    rebuildCandidates = findRebuildCalls(parsed);
    const bestRecords = rebuildCandidates[0]?.records || 0;
    result.detection.rebuildHost = bestRecords >= 6 && hasHostWrapper(parsed);
    // AST-validated shard records (3-5 shards, every record in range) are
    // specific enough on their own at scale, e.g. when the host wrapper
    // was stripped and the globals renamed.
    result.detection.rebuildShards = bestRecords >= 20;
  }

  // Fail-closed: banner or pool alone never detects.
  result.detected = result.detection.leakD
    || result.detection.rebuildHost
    || result.detection.rebuildShards
    || result.detection.lineMap;
  result.stats.detection = result.detection;
  if (!result.detected || !parsed) {
    result.stats.presetGuess = result.detection.lineMap ? 'Minify-like' : null;
    return result;
  }

  const bindings = collectBindings(parsed);

  const pool = extractPool(parsed, bindings, errors);
  result.pool = {
    count: pool.count,
    decoded: pool.decoded,
    shift: pool.shift,
    offset: pool.offset,
    arrName: pool.arrName,
    wrapperName: pool.wrapperName,
    prefix64: pool.prefix64,
    prefix85: pool.prefix85,
    encoding: pool.encoding,
    wrappers: Object.fromEntries(pool.wrappers || []),
  };

  const { strings, group, keys } = extractStrings(parsed, bindings, pool, errors);
  result.strings = strings;

  let protoInfo = null;
  if (rebuildCandidates.length > 0) {
    if (rebuildCandidates[1] && rebuildCandidates[1].records === rebuildCandidates[0].records) {
      errors.push({ code: 'REBUILD_AMBIGUOUS', message: 'two rebuild calls with equal record counts' });
    } else {
      const candidate = rebuildCandidates[0];
      const resolveValue = makeValueResolver(pool, strings, group);
      const { proto, unresolvedCount } = rebuildProto(candidate, resolveValue, errors);
      result.proto = proto;
      protoInfo = {
        tableCount: candidate.count,
        rootId: candidate.rootId,
        shardCount: candidate.shards.entries.length,
        recordCount: candidate.records,
        unresolvedValues: unresolvedCount,
        shape: protoShape(proto),
      };
    }
  } else if (!result.detection.lineMap) {
    errors.push({ code: 'REBUILD_NOT_FOUND', message: 'no rebuild(shards,count,root) call found' });
  }

  result.stats = {
    ...result.stats,
    poolCount: pool.count,
    poolEncoding: pool.encoding,
    poolShift: pool.shift,
    wrapperOffset: pool.offset,
    lookup64Size: pool.lookup64Size || 0,
    lookup85Size: pool.lookup85Size || 0,
    decryptCalls: group ? group.calls.length : 0,
    decryptedStrings: strings.size,
    encryptKeysFound: !!keys,
    encryptKeys: keys,
    proto: protoInfo,
    presetGuess: result.detection.lineMap && !result.proto ? 'Minify-like'
      : result.proto && pool.count > 0 && group ? 'Medium/Strong-like'
        : result.proto && pool.count > 0 ? 'Weak-like'
          : result.proto ? 'Vmify/Cff-like' : null,
  };
  return result;
}

module.exports = {
  extractPrometheusRust,
  _internals: {
    tokenize,
    parseSource,
    evalNumeric,
    luaMod,
    decryptString,
    isPrimitiveRoot257,
    evalNumericSource(text) {
      const { tokens } = tokenize(text);
      const parser = new Parser(tokens);
      const expr = parser.parseExpr();
      if (parser.peek().type !== 'eof') throw new Error('trailing tokens');
      return evalNumeric(expr);
    },
  },
};
