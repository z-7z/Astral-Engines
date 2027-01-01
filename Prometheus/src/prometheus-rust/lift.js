'use strict';
/* Prometheus-Rust format decoder. Based on Prometheus by Elias Oelschner,
 * https://github.com/prometheus-lua/Prometheus (format analysis only;
 * no obfuscator code is included or executed). Static analysis only:
 * submitted samples are never executed by this module. */
/*
 * rust-lift.js — رافع bytecode لمفكك Prometheus-Rust (prostone4/Prometheus-Rust).
 *
 * يأخذ سورس ملف مشفّر بالأداة، يستخدم وحدتين مختبرتين:
 *   - rust-extract.js: extractPrometheusRust (pool/EncryptStrings/shards/proto)
 *   - rust-opcodes.js: recoverOpcodeMap (62/64، NIL/CLEAR غامضان، argSlots،
 *     countKey، fieldKeys جزئية: code/constants/children/captures)
 * ثم يرفع شجرة الـproto إلى Luau مقروء منظم.
 *
 * حقائق من سورس المترجم (upstream/src/prom-core/src/vm):
 *   - الثوابت والأبناء والـcaptures والـparams قوائم 1-based (data.rs: i+1)،
 *     وLOAD يقرأ K[b] وCLOSURE يقرأ children[b] (runtime_dispatch.rs).
 *   - opcode سالب يعني تغيّر سطر: slot1 = -(id + 65*line) (data.rs/layout.rs).
 *   - captures: موجب = سجل محلي (cell) في الأب، سالب = upvalue أب (data.rs).
 *   - params: سالب = ملتقط (cell)، والسجلات بالترتيب 1..n لأنها تُخصّص أولًا
 *     في الإطار قبل الجسم (compiler.rs: function_literal_into + alloc_at).
 *   - CALL/CALLn: خانة d هي وضع النتائج: 0=لا نتيجة، 1=نتيجة واحدة،
 *     -1=حزمة multret، 2=نتيجتان في a وa+1 (calls.rs + runtime_calls.rs).
 *   - NIL وCLEAR جسمان متطابقان في الـruntime (R[a]=nil)؛ يُرفعان كلاهما
 *     إلى `= nil` مع توثيق، ولا يُدّعى التمييز بينهما.
 *
 * الأسماء صادقة: دلالية فقط بدليل صريح (GetService/خاصية/مفتاح تخزين/
 * اسم proto)، وإلا var_N/arg_N/up_N، بلا أسماء أصلية مدّعاة. الناتج
 * reconstructed pseudo-source وليس السورس الأصلي. لا تنفيذ للعينة إطلاقًا:
 * تحليل ثابت فقط.
 *
 * الاستعمال:
 *   const { liftPrometheusRust } = require('./lift');
 *   liftPrometheusRust(source)
 *     -> { code, stats:{instructions, protos, unresolved:[], markers, ...},
 *          partial:boolean, warnings:[] }
 * واجهة اختبار داخلية:
 *   _internals.liftProtoTree(rawRootProto, {map, argSlots, fieldKeys, countKey, unresolved})
 *   حيث rawRootProto جدول proto خام بمفاتيح حقول عشوائية كما في shards.
 */

const { extractPrometheusRust } = require('./extract');
const { recoverOpcodeMap } = require('./opcodes');

/* ------------------------------------------------------------------ */
/* أدوات عامة                                                          */
/* ------------------------------------------------------------------ */

const isTable = (v) => typeof v === 'object' && v !== null;
const isInt = (v) => typeof v === 'number' && Number.isInteger(v);

function listOf(table) {
  // جدول JS بمفاتيح "1".."n" -> مصفوفة، أو null إن لم يكن متصلًا من 1
  if (!isTable(table)) return null;
  const keys = Object.keys(table);
  const n = keys.length;
  const out = new Array(n);
  for (const k of keys) {
    const i = Number(k);
    if (!isInt(i) || i < 1 || i > n) return null;
    out[i - 1] = table[k];
  }
  return out;
}

const LUA_KEYWORDS = new Set([
  'and', 'break', 'do', 'else', 'elseif', 'end', 'false', 'for', 'function',
  'goto', 'if', 'in', 'local', 'nil', 'not', 'or', 'repeat', 'return', 'then',
  'true', 'until', 'while', 'continue',
]);
const isIdent = (s) => typeof s === 'string' && /^[A-Za-z_][A-Za-z0-9_]*$/.test(s) && !LUA_KEYWORDS.has(s);

function quoteString(s) {
  // السلاسل من الاستخراج latin1 (بايتات)؛ نخرج ASCII آمنًا فقط
  let out = '"';
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i) & 0xff;
    if (c === 0x22) out += '\\"';
    else if (c === 0x5c) out += '\\\\';
    else if (c === 0x0a) out += '\\n';
    else if (c === 0x0d) out += '\\r';
    else if (c === 0x09) out += '\\t';
    else if (c >= 0x20 && c < 0x7f) out += String.fromCharCode(c);
    else out += '\\' + String(c).padStart(3, '0');
  }
  return out + '"';
}

function numberLiteral(v) {
  if (Number.isNaN(v)) return '(0/0)';
  if (v === Infinity) return '(1/0)';
  if (v === -Infinity) return '(-1/0)';
  if (Object.is(v, -0)) return '-0';
  if (Number.isInteger(v) && Math.abs(v) < 1e15) return String(v);
  let s = String(v);
  if (!/[.eE]/.test(s)) s += '.0';
  return s;
}

function constLiteral(v) {
  if (v === null || v === undefined) return 'nil';
  if (typeof v === 'boolean') return v ? 'true' : 'false';
  if (typeof v === 'number') return numberLiteral(v);
  if (typeof v === 'string') return quoteString(v);
  return 'nil';
}

/* ------------------------------------------------------------------ */
/* عقد التعابير والجمل (IR)                                            */
/* ------------------------------------------------------------------ */

const E = {
  const: (value) => ({ kind: 'const', value }),
  nil: () => ({ kind: 'const', value: null }),
  var: (name, reg) => ({ kind: 'var', name, reg: reg ?? null }),
  global: (name) => ({ kind: 'global', name }),
  index: (base, key) => ({ kind: 'index', base, key }),
  call: (func, args, opts = {}) => ({ kind: 'call', func, args, method: opts.method || null }),
  bin: (op, left, right) => ({ kind: 'bin', op, left, right }),
  un: (op, arg) => ({ kind: 'un', op, arg }),
  table: (entries) => ({ kind: 'table', entries }), // {index?, key?, value} أو {expand:pack}
  closure: (child) => ({ kind: 'closure', child }),
  pack: (items, tail) => ({ kind: 'pack', items, tail: tail || null }),
  vararg: () => ({ kind: 'vararg' }),
  expand: (pack) => ({ kind: 'expand', pack }),
  unpackPack: (expr) => ({ kind: 'unpackPack', expr }),
};

function exprPure(e) {
  if (!e) return true;
  switch (e.kind) {
    case 'const': case 'var': case 'global': case 'vararg': return true;
    case 'bin': return exprPure(e.left) && exprPure(e.right);
    case 'un': return exprPure(e.arg);
    case 'table': return e.entries.every((en) => (en.expand ? packPure(en.expand) : exprPure(en.value) && (!en.key || exprPure(en.key))));
    case 'closure': return true;
    case 'pack': return packPure(e);
    default: return false; // index/call/unpackPack قد يكون لها آثار (metamethods)
  }
}
function packPure(p) {
  return p.items.every(exprPure) && (!p.tail || p.tail.kind === 'vararg');
}

function cloneExpr(e) {
  if (!e || typeof e !== 'object') return e;
  if (Array.isArray(e)) return e.map(cloneExpr);
  const out = {};
  for (const [k, v] of Object.entries(e)) {
    if (k === 'child') { out[k] = v; continue; } // جسم closure لا يُستنسخ
    out[k] = (v && typeof v === 'object') ? cloneExpr(v) : v;
  }
  return out;
}

// يمر على عقد تعبير (لا يدخل أجسام closures؛ أسماء upvalues تُعالج خارجيًا)
function walkExpr(e, fn) {
  if (!e || typeof e !== 'object') return;
  fn(e);
  switch (e.kind) {
    case 'index': walkExpr(e.base, fn); walkExpr(e.key, fn); break;
    case 'call':
      if (e.method) walkExpr(e.method.base, fn); else walkExpr(e.func, fn);
      e.args.forEach((a) => walkExpr(a, fn));
      break;
    case 'bin': walkExpr(e.left, fn); walkExpr(e.right, fn); break;
    case 'un': walkExpr(e.arg, fn); break;
    case 'table':
      e.entries.forEach((en) => {
        if (en.expand) walkPack(en.expand, fn);
        else { if (en.key) walkExpr(en.key, fn); walkExpr(en.value, fn); }
      });
      break;
    case 'pack': walkPack(e, fn); break;
    case 'expand': walkPack(e.pack, fn); break;
    case 'unpackPack': walkExpr(e.expr, fn); break;
    default: break;
  }
}
function walkPack(p, fn) {
  p.items.forEach((i) => walkExpr(i, fn));
  if (p.tail && p.tail.kind !== 'vararg') walkExpr(p.tail, fn);
}

function transformExpr(e, fn) {
  if (!e || typeof e !== 'object') return e;
  const replaced = fn(e);
  if (replaced !== undefined) return replaced;
  switch (e.kind) {
    case 'index': return E.index(transformExpr(e.base, fn), transformExpr(e.key, fn));
    case 'call': {
      const args = e.args.map((a) => transformExpr(a, fn));
      if (e.method) return E.call(null, args, { method: { base: transformExpr(e.method.base, fn), name: e.method.name } });
      return E.call(transformExpr(e.func, fn), args);
    }
    case 'bin': return E.bin(e.op, transformExpr(e.left, fn), transformExpr(e.right, fn));
    case 'un': return E.un(e.op, transformExpr(e.arg, fn));
    case 'table': return E.table(e.entries.map((en) => en.expand
      ? { expand: transformPack(en.expand, fn) }
      : { index: en.index ?? null, key: en.key ? transformExpr(en.key, fn) : null, value: transformExpr(en.value, fn) }));
    case 'pack': return transformPack(e, fn);
    case 'expand': return E.expand(transformPack(e.pack, fn));
    case 'unpackPack': return E.unpackPack(transformExpr(e.expr, fn));
    default: return e;
  }
}
function transformPack(p, fn) {
  return E.pack(
    p.items.map((i) => transformExpr(i, fn)),
    p.tail && p.tail.kind !== 'vararg' ? transformExpr(p.tail, fn) : p.tail,
  );
}

function varUsesInExpr(e, name) {
  let n = 0;
  walkExpr(e, (x) => { if (x.kind === 'var' && x.name === name) n++; });
  return n;
}
function varsReadInExpr(e, into = new Set()) {
  walkExpr(e, (x) => { if (x.kind === 'var') into.add(x.name); });
  return into;
}

/* ------------------------------------------------------------------ */
/* تصيير (render)                                                      */
/* ------------------------------------------------------------------ */

const BIN_PREC = {
  or: 1, and: 2,
  '<': 3, '>': 3, '<=': 3, '>=': 3, '~=': 3, '==': 3,
  '..': 4, '+': 5, '-': 5, '*': 6, '/': 6, '//': 6, '%': 6, '^': 8,
};
const RIGHT_ASSOC = new Set(['..', '^']);

function renderPackExpansion(p, indent) {
  const parts = p.items.map((i) => renderExpr(i, 0, indent));
  if (p.tail) {
    if (p.tail.kind === 'vararg') parts.push('...');
    else parts.push(renderExpr(p.tail, 0, indent));
  }
  return parts;
}

function renderExpr(e, parentPrec = 0, indent = '') {
  switch (e.kind) {
    case 'const': return constLiteral(e.value);
    case 'var': return e.name;
    case 'global': return isIdent(e.name) ? e.name : `_G[${quoteString(e.name)}]`;
    case 'vararg': return '...';
    case 'unpackPack': {
      const inner = renderExpr(e.expr, 0, indent);
      return `table.unpack(${inner}, 1, ${inner}.n)`;
    }
    case 'pack': {
      const parts = renderPackExpansion(e, indent);
      return `table.pack(${parts.join(', ')})`;
    }
    case 'expand': return renderPackExpansion(e.pack, indent).join(', ');
    case 'index': {
      const base = renderPostfixBase(e.base, indent);
      if (e.key.kind === 'const' && typeof e.key.value === 'string' && isIdent(e.key.value)) {
        return `${base}.${e.key.value}`;
      }
      return `${base}[${renderExpr(e.key, 0, indent)}]`;
    }
    case 'call': {
      const argParts = [];
      e.args.forEach((a, i) => {
        if (a.kind === 'expand') {
          const parts = renderPackExpansion(a.pack, indent);
          if (i === e.args.length - 1) argParts.push(...parts);
          else if (parts.length) argParts.push(`(${parts.join(', ')})`);
        } else argParts.push(renderExpr(a, 0, indent));
      });
      if (e.method) {
        return `${renderPostfixBase(e.method.base, indent)}:${e.method.name}(${argParts.join(', ')})`;
      }
      return `${renderPostfixBase(e.func, indent)}(${argParts.join(', ')})`;
    }
    case 'bin': {
      const prec = BIN_PREC[e.op];
      const rightAssoc = RIGHT_ASSOC.has(e.op);
      const left = renderExpr(e.left, rightAssoc ? prec + 1 : prec, indent);
      const right = renderExpr(e.right, rightAssoc ? prec : prec + 1, indent);
      const s = `${left} ${e.op} ${right}`;
      return prec < parentPrec ? `(${s})` : s;
    }
    case 'un': {
      const prec = 7;
      let inner = renderExpr(e.arg, prec + (e.op === '-' ? 0 : 0), indent);
      if (e.arg.kind === 'un' && e.op === '-' && e.arg.op === '-') inner = `(${inner})`;
      if (e.arg.kind === 'bin' && BIN_PREC[e.arg.op] === 8 && e.op === '-') {
        // -x^2 في Lua تعني -(x^2) أصلًا، لا حاجة لأقواس
      }
      const s = e.op === 'not' ? `not ${inner}` : `${e.op}${inner}`;
      return prec < parentPrec ? `(${s})` : s;
    }
    case 'table': {
      if (e.entries.length === 0) return '{}';
      let positional = 1;
      const parts = e.entries.map((en) => {
        if (en.expand) { positional = null; return renderPackExpansion(en.expand, indent).join(', '); }
        const v = renderExpr(en.value, 0, indent);
        if (en.key) {
          if (en.key.kind === 'const' && typeof en.key.value === 'string' && isIdent(en.key.value)) {
            return `${en.key.value} = ${v}`;
          }
          return `[${renderExpr(en.key, 0, indent)}] = ${v}`;
        }
        if (en.index != null) {
          if (positional !== null && en.index === positional) { positional++; return v; }
          return `[${en.index}] = ${v}`;
        }
        if (positional !== null) positional++;
        return v;
      });
      const oneLine = `{${parts.join(', ')}}`;
      if (oneLine.length <= 100 && !oneLine.includes('\n')) return oneLine;
      const inner = indent + '    ';
      return `{\n${parts.map((p) => inner + p.replace(/\n/g, '\n' + inner)).join(',\n')},\n${indent}}`;
    }
    case 'closure': {
      return renderClosure(e.child, indent, 'function');
    }
    default: return 'nil';
  }
}

function renderClosure(child, indent, head) {
  const params = child.paramNames.slice();
  if (child.vararg) params.push('...');
  const body = renderFunctionBody(child, indent + '    ');
  if (!body) return `${head}(${params.join(', ')}) end`;
  return `${head}(${params.join(', ')})\n${body}\n${indent}end`;
}

function renderPostfixBase(e, indent) {
  if (['var', 'global', 'index', 'call'].includes(e.kind)) return renderExpr(e, 0, indent);
  return `(${renderExpr(e, 0, indent)})`;
}

function renderTarget(t, indent) {
  if (t.kind === 'var') return t.name;
  if (t.kind === 'global') return isIdent(t.name) ? t.name : `_G[${quoteString(t.name)}]`;
  return renderExpr(t, 0, indent);
}

function renderBlock(stmts, indent) {
  const lines = [];
  for (const s of stmts) {
    const r = renderStmt(s, indent);
    if (r) lines.push(r);
  }
  return lines.join('\n');
}

function renderStmt(s, indent) {
  const pad = indent;
  switch (s.kind) {
    case 'nop': return '';
    case 'comment': return `${pad}-- ${s.text}`;
    case 'raw': return pad + s.text;
    case 'label': return `${pad}::${s.label}::`;
    case 'goto': return `${pad}goto ${s.label}`;
    case 'break': return `${pad}break`;
    case 'continue': return `${pad}continue`;
    case 'assign': {
      if (s.funcDef && s.values.length === 1 && s.values[0].kind === 'closure') {
        const t = s.targets[0];
        const head = t.kind === 'var' ? `${pad}local function ${t.name}`
          : t.kind === 'global' ? `${pad}function ${t.name}`
            : `${pad}function ${renderPostfixBase(t.base, indent)}.${t.key.value}`;
        return renderClosure(s.values[0].child, indent, head);
      }
      const targets = s.targets.map((t) => renderTarget(t, indent)).join(', ');
      const values = s.values.map((v) => renderExpr(v, 0, indent)).join(', ');
      return `${pad}${s.localDecl ? 'local ' : ''}${targets} = ${values}`;
    }
    case 'expr': return pad + renderExpr(s.value, 0, indent);
    case 'return': {
      if (s.pack) {
        const parts = renderPackExpansion(s.pack, indent);
        return `${pad}return ${parts.join(', ')}`;
      }
      if (!s.values.length) return `${pad}return`;
      return `${pad}return ${s.values.map((v) => renderExpr(v, 0, indent)).join(', ')}`;
    }
    case 'if': {
      let out = '';
      s.branches.forEach((br, i) => {
        out += `${i === 0 ? pad + 'if' : pad + 'elseif'} ${renderExpr(br.cond, 0, indent)} then\n`;
        const body = renderBlock(br.body, indent + '    ');
        if (body) out += body + '\n';
      });
      if (s.elseBody && s.elseBody.length) {
        out += `${pad}else\n${renderBlock(s.elseBody, indent + '    ')}\n`;
      }
      out += `${pad}end`;
      return out;
    }
    case 'while': {
      if (s.condStmts && s.condStmts.length) {
        const inner = indent + '    ';
        let out = `${pad}while true do\n`;
        const cs = renderBlock(s.condStmts, inner);
        if (cs) out += cs + '\n';
        out += `${inner}if not (${renderExpr(s.cond, 0, inner)}) then\n${inner}    break\n${inner}end\n`;
        const body = renderBlock(s.body, inner);
        if (body) out += body + '\n';
        out += `${pad}end`;
        return out;
      }
      let out = `${pad}while ${renderExpr(s.cond, 0, indent)} do\n`;
      const body = renderBlock(s.body, indent + '    ');
      if (body) out += body + '\n';
      out += `${pad}end`;
      return out;
    }
    case 'repeat': {
      let out = `${pad}repeat\n`;
      const body = renderBlock(s.body, indent + '    ');
      if (body) out += body + '\n';
      out += `${pad}until ${renderExpr(s.cond, 0, indent)}`;
      return out;
    }
    case 'fornum': {
      const step = s.step && !(s.step.kind === 'const' && s.step.value === 1)
        ? `, ${renderExpr(s.step, 0, indent)}` : '';
      let out = `${pad}for ${s.varName} = ${renderExpr(s.init, 0, indent)}, ${renderExpr(s.limit, 0, indent)}${step} do\n`;
      const body = renderBlock(s.body, indent + '    ');
      if (body) out += body + '\n';
      out += `${pad}end`;
      return out;
    }
    case 'forin': {
      let out = `${pad}for ${s.vars.join(', ')} in ${s.exprs.map((x) => renderExpr(x, 0, indent)).join(', ')} do\n`;
      const body = renderBlock(s.body, indent + '    ');
      if (body) out += body + '\n';
      out += `${pad}end`;
      return out;
    }
    case 'do': {
      const body = renderBlock(s.body, indent + '    ');
      return `${pad}do\n${body}\n${pad}end`;
    }
    default: return '';
  }
}

function renderFunctionBody(fn, indent) {
  const lines = [];
  if (fn.declaredVars && fn.declaredVars.length) {
    lines.push(`${indent}local ${fn.declaredVars.join(', ')}`);
  }
  const body = renderBlock(fn.stmts, indent);
  if (body) lines.push(body);
  return lines.join('\n');
}

/* ------------------------------------------------------------------ */
/* تحديد حقول الـproto وفك التعليمات                                    */
/* ------------------------------------------------------------------ */

function isInstructionTable(v) {
  const list = listOf(v);
  if (!list || list.length === 0) return false;
  return list.every((ins) => {
    if (!isTable(ins)) return false;
    const keys = Object.keys(ins);
    if (!keys.length) return false;
    for (const k of keys) {
      const slot = Number(k);
      if (!isInt(slot) || slot < 1 || slot > 5) return false;
      const val = ins[k];
      if (typeof val === 'number') continue;
      const sub = listOf(val);
      if (!sub || !sub.every((x) => typeof x === 'number')) return false;
    }
    return typeof ins[1] === 'number' && ins[1] !== 0;
  });
}

function isProtoLike(v, knownFieldKeys) {
  if (!isTable(v)) return false;
  if (knownFieldKeys && knownFieldKeys.code != null && isInstructionTable(v[knownFieldKeys.code])) return true;
  return Object.values(v).some((f) => isInstructionTable(f));
}

function isProtoTable(v, knownFieldKeys) {
  const list = listOf(v);
  return !!list && list.length > 0 && list.every((p) => isProtoLike(p, knownFieldKeys));
}

function isScalarList(v) {
  const list = listOf(v);
  return !!list && list.every((x) => x === null || ['number', 'string', 'boolean'].includes(typeof x));
}
function isNumericIntList(v) {
  const list = listOf(v);
  return !!list && list.length > 0 && list.every((x) => isInt(x) && x !== 0);
}
const isParamsPattern = (list) => list.length > 0 && list.every((x, i) => Math.abs(x) === i + 1);

// سجلات التعليمة فقط (لا فهارس ثوابت/أهداف قفز/أوضاع نتائج)
function registerOperandsOf(ins) {
  if (!ins.op) return [];
  const regs = [];
  const add = (v) => { if (isInt(v) && v > 0) regs.push(v); };
  const addList = (v) => { if (Array.isArray(v)) v.forEach((x) => add(Math.abs(x))); };
  const { op, a, b, c, d } = ins;
  switch (op) {
    case 'LOAD': case 'GLOBAL': case 'GLOBALV': case 'CLOSURE': case 'GETUP': case 'VARARG':
    case 'TABLE': case 'GETSORT': case 'NIL': case 'CLEAR': case 'NILCLEAR': case 'ITERCHECK':
      add(a); break;
    case 'SETGLOBAL': case 'SETUP': add(b); break;
    case 'MOVE': case 'CELL': case 'GETCELL': case 'SETCELL': case 'NOT': case 'NEG': case 'LEN':
      add(a); add(b); break;
    case 'GETTABLE': case 'SETTABLE': case 'CHECKMETHOD': case 'FORPREP':
      add(a); add(b); add(c); break;
    case 'EXPAND': add(a); if (Array.isArray(c)) addList(c); else add(c); break;
    case 'ARGS': add(a); addList(b); add(c); break;
    case 'TAKE': add(a); add(b); break;
    case 'CALL': add(a); add(b); add(c); break;
    case 'CALL0': case 'CALL1': case 'CALL2': case 'CALL3':
      add(a); add(b); addList(c); if (d === 2) add(a + 1); break;
    case 'TAILCALL': add(a); add(b); break;
    case 'TAILCALL0': case 'TAILCALL1': case 'TAILCALL2': case 'TAILCALL3':
      add(a); addList(b); break;
    case 'RETURN': case 'RETURN1': add(a); break;
    case 'RETURN2': add(a); add(b); break;
    case 'RETURN3': add(a); add(b); add(c); break;
    case 'JFALSE': case 'JTRUE': add(a); break;
    case 'FORCHECK': add(a); add(b); add(c); add(d); break;
    case 'FORNEXT': add(a); add(b); add(c); break;
    case 'ITERNEXT': add(a); add(b); add(c); if (Array.isArray(d)) { add(Math.abs(d[1])); add(Math.abs(d[2])); } break;
    case 'CLEARS': addList(a); break;
    case 'ADDSUB': add(a); add(b); add(c); add(d); break;
    default:
      if (BIN_OPS_LIFT[op]) { add(a); add(b); add(c); }
      break;
  }
  return regs;
}
const BIN_OPS_LIFT = {
  ADD: 1, SUB: 1, MUL: 1, DIV: 1, IDIV: 1, MOD: 1, POW: 1, CONCAT: 1,
  LT: 1, LE: 1, GT: 1, GE: 1, EQ: 1, NE: 1,
};

/*
 * يحدد حقول proto خام. fieldKeys المعروفة من الـruntime (code/constants/
 * children/captures) تُستخدم أولًا؛ البقية تُصنّف بشكل البيانات fail-closed:
 * أي غموض مؤثر يُسجَّل في warnings ويجعل الناتج partial.
 * يعيد {code, constants, children, captures, params, vararg, name,
 *        maxRegister, line, fieldKeysUsed, ambiguous:[], unknownFields:[]}
 * حيث code/constants/... قوائم JS (أو null عند الغياب المشروع).
 */
function identifyProtoFields(raw, knownFieldKeys, ctx) {
  const known = knownFieldKeys || {};
  const out = {
    code: null, constants: null, children: null, captures: null, params: null,
    vararg: false, name: null, maxRegister: null, line: null,
    fieldKeysUsed: {}, ambiguous: [], unknownFields: [],
  };
  if (!isTable(raw)) {
    out.ambiguous.push('proto is not a table');
    return out;
  }
  const entries = Object.entries(raw).map(([k, v]) => ({ key: Number(k), value: v }));
  const claimed = new Set();
  const claim = (field, entry, list) => {
    out[field] = list;
    out.fieldKeysUsed[field] = entry.key;
    claimed.add(entry.key);
  };

  // 1) مفاتيح معروفة من الـruntime
  for (const field of ['code', 'constants', 'children', 'captures']) {
    if (known[field] == null) continue;
    const entry = entries.find((e) => e.key === known[field]);
    if (entry) {
      const list = listOf(entry.value);
      if (list) claim(field, entry, list);
      else out.ambiguous.push(`field ${field} (key ${entry.key}) is not a contiguous list`);
    }
  }

  const rest = () => entries.filter((e) => !claimed.has(e.key));

  // 2) code: جدول تعليمات فريد الشكل
  if (!out.code) {
    const cands = rest().filter((e) => isInstructionTable(e.value));
    if (cands.length === 1) claim('code', cands[0], listOf(cands[0].value));
    else if (cands.length > 1) out.ambiguous.push('multiple instruction-table fields; code field ambiguous');
  }
  // 3) children: جدول protos فريد الشكل
  if (!out.children) {
    const cands = rest().filter((e) => isProtoTable(e.value, known));
    if (cands.length === 1) claim('children', cands[0], listOf(cands[0].value));
    else if (cands.length > 1) out.ambiguous.push('multiple proto-table fields; children field ambiguous');
  }

  // فك التعليمات مبكرًا لاستخراج أدلة (LOAD/GLOBAL/GETUP) لتصنيف القوائم
  const decoded = out.code ? decodeInstructions(out.code, ctx) : [];
  let maxConstIdx = 0;
  let maxUpIdx = 0;
  let usesClosure = false;
  for (const ins of decoded) {
    if (!ins.op) continue;
    if ((ins.op === 'LOAD' || ins.op === 'GLOBAL' || ins.op === 'GLOBALV') && isInt(ins.b)) {
      maxConstIdx = Math.max(maxConstIdx, ins.b);
    }
    if (ins.op === 'SETGLOBAL' && isInt(ins.a)) maxConstIdx = Math.max(maxConstIdx, ins.a);
    if (ins.op === 'GETUP' && isInt(ins.b)) maxUpIdx = Math.max(maxUpIdx, ins.b);
    if (ins.op === 'SETUP' && isInt(ins.a)) maxUpIdx = Math.max(maxUpIdx, ins.a);
    if (ins.op === 'CLOSURE') usesClosure = true;
  }
  out._decoded = decoded;
  out._maxUpIdx = maxUpIdx;

  // 4) قوائم سكالرية متبقية: constants / params / captures بالتسجيل
  const scalarLists = rest().filter((e) => isTable(e.value) && isScalarList(e.value));
  const needFields = ['constants', 'params', 'captures'].filter((f) => !out[f]);
  if (scalarLists.length && needFields.length) {
    const scoreFor = (field, entry) => {
      const list = listOf(entry.value);
      if (field === 'constants') {
        if (maxConstIdx > 0 && list.length < maxConstIdx) return -Infinity;
        let s = 1;
        if (list.some((x) => typeof x === 'string' || typeof x === 'boolean' || x === null || (typeof x === 'number' && !Number.isInteger(x)))) s += 10;
        if (maxConstIdx > 0) s += 5;
        return s;
      }
      if (!isNumericIntList(entry.value)) return -Infinity;
      if (field === 'params') {
        // سجلات params تُخصّص أولًا في الإطار: بالضبط ±1,±2,... (compiler.rs)
        return isParamsPattern(list) ? 10 : -Infinity;
      }
      // captures
      if (ctx.isRoot) return -Infinity; // الجذر بلا أب: لا captures
      if (maxUpIdx > 0 && list.length < maxUpIdx) return -Infinity;
      let s = 1;
      if (maxUpIdx > 0) s += 10;
      if (ctx.childNeedsUpvalues && list.length >= ctx.childNeedsUpvalues) s += 3;
      return s;
    };
    // بحث شامل صغير: إسناد كل قائمة لحقل أو تركها
    let best = null;
    const assignments = [];
    const search = (i, usedFields, chosen, score) => {
      if (i === scalarLists.length) {
        assignments.push({ chosen: chosen.slice(), score });
        return;
      }
      search(i + 1, usedFields, chosen, score); // ترك القائمة بلا إسناد
      for (const field of needFields) {
        if (usedFields.has(field)) continue;
        const s = scoreFor(field, scalarLists[i]);
        if (s === -Infinity) continue;
        usedFields.add(field);
        chosen.push({ field, entry: scalarLists[i] });
        search(i + 1, usedFields, chosen, score + s);
        chosen.pop();
        usedFields.delete(field);
      }
    };
    search(0, new Set(), [], 0);
    assignments.sort((a, b) => b.score - a.score);
    best = assignments[0];
    const signature = (a) => a.chosen.map((c) => `${c.field}:${c.entry.key}`).sort().join('|');
    const tied = assignments.filter((a) => a.score === best.score && signature(a) !== signature(best));
    // غموض مؤثر فقط إن اختلف إسناد الحقول المطلوبة فعلًا
    const requiredUsed = (op) => (op === 'LOAD' || op === 'GLOBAL' || op === 'GLOBALV' || op === 'SETGLOBAL');
    const constRequired = maxConstIdx > 0;
    const capturesRequired = maxUpIdx > 0 || (ctx.childNeedsUpvalues > 0);
    if (tied.length) {
      const differs = (field) => {
        const mine = best.chosen.find((c) => c.field === field);
        return tied.some((a) => {
          const other = a.chosen.find((c) => c.field === field);
          return (mine && mine.entry.key) !== (other && other.entry.key);
        });
      };
      if ((constRequired && differs('constants')) || (capturesRequired && differs('captures')) || differs('params')) {
        out.ambiguous.push('scalar-list fields (constants/params/captures) are ambiguous by shape');
      }
    }
    void requiredUsed;
    for (const { field, entry } of best.chosen) claim(field, entry, listOf(entry.value));
    if (constRequired && !out.constants) out.ambiguous.push('constants referenced but no constants field identified');
    if (capturesRequired && !out.captures && !ctx.isRoot) out.ambiguous.push('upvalues referenced but no captures field identified');
  } else {
    if (maxConstIdx > 0 && !out.constants) out.ambiguous.push('constants referenced but no constants field identified');
    if (maxUpIdx > 0 && !out.captures && !ctx.isRoot) out.ambiguous.push('upvalues referenced but no captures field identified');
  }
  if (usesClosure && !out.children) out.ambiguous.push('CLOSURE used but no children field identified');

  // 5) حقول سكالرية: vararg (bool)، name (string)، max_register/line (أرقام)
  const scalarNums = [];
  for (const entry of rest()) {
    const v = entry.value;
    if (typeof v === 'boolean') {
      if (v === true && !out.fieldKeysUsed.vararg) {
        out.vararg = true;
        out.fieldKeysUsed.vararg = entry.key;
        claimed.add(entry.key);
      }
    } else if (typeof v === 'string') {
      if (out.name === null) {
        out.name = v;
        out.fieldKeysUsed.name = entry.key;
        claimed.add(entry.key);
      }
    } else if (typeof v === 'number') {
      scalarNums.push(entry);
    }
  }
  if (scalarNums.length) {
    // أقصى سجل مستعمل فعليًا من التعليمات/params
    let maxReg = 0;
    for (const ins of decoded) {
      for (const reg of registerOperandsOf(ins)) maxReg = Math.max(maxReg, reg);
    }
    if (out.params) maxReg = Math.max(maxReg, out.params.length);
    const nums = scalarNums.map((e) => e.value);
    if (nums.length === 2) {
      const [x, y] = nums;
      let maxEntry = null;
      if (x >= maxReg && y < maxReg) maxEntry = scalarNums[0];
      else if (y >= maxReg && x < maxReg) maxEntry = scalarNums[1];
      else if (x === maxReg && y !== maxReg) maxEntry = scalarNums[0];
      else if (y === maxReg && x !== maxReg) maxEntry = scalarNums[1];
      if (maxEntry) {
        const lineEntry = scalarNums.find((e) => e !== maxEntry);
        out.maxRegister = maxEntry.value;
        out.fieldKeysUsed.max_register = maxEntry.key;
        out.line = lineEntry.value;
        out.fieldKeysUsed.line = lineEntry.key;
        claimed.add(maxEntry.key); claimed.add(lineEntry.key);
      } else {
        // غموض بيانات وصفية فقط: لا يؤثر في الرفع
        out.ambiguous.push(`max_register/line ambiguous by shape (values ${nums.join(', ')}, max register used ${maxReg})`);
        out._metadataAmbiguous = true;
        scalarNums.forEach((e) => claimed.add(e.key));
      }
    } else if (nums.length === 1) {
      const e = scalarNums[0];
      if (e.value >= maxReg) { out.maxRegister = e.value; out.fieldKeysUsed.max_register = e.key; }
      else { out.line = e.value; out.fieldKeysUsed.line = e.key; }
      claimed.add(e.key);
    } else {
      out.ambiguous.push(`unexpected ${nums.length} numeric scalar fields`);
      scalarNums.forEach((e) => claimed.add(e.key));
    }
  }

  for (const entry of rest()) out.unknownFields.push(entry.key);
  if (out.unknownFields.length) {
    out.ambiguous.push(`unknown proto field key(s): ${out.unknownFields.join(', ')}`);
  }
  if (!out.code) out.ambiguous.push('code field not identified');
  return out;
}

/*
 * فك تعليمات خام: slot1 هو الـopcode (سالب = -(id+65*line))، وخانات
 * a/b/c/d مبدّلة حسب argSlots. القوائم المضمّنة تتحول لمصفوفات.
 */
function decodeInstructions(codeList, ctx) {
  const { map, argSlots, ambiguousIds } = ctx;
  return codeList.map((rawIns, i) => {
    const pc = i + 1;
    const slot1 = rawIns[1];
    let id = slot1;
    let line = null;
    if (typeof slot1 === 'number' && slot1 < 0) {
      const v = -slot1;
      id = v % 65;
      line = (v - id) / 65;
      if (id === 0) id = 65; // لا يحدث في مخرجات سليمة (ids 1..64)
    }
    const arg = (slot) => {
      const v = rawIns[slot];
      if (v === undefined) return undefined;
      if (isTable(v)) return listOf(v) || [];
      return v;
    };
    let op = map ? map[id] : undefined;
    let ambiguousNilClear = false;
    if (!op && ambiguousIds && ambiguousIds.has(id)) {
      op = 'NILCLEAR'; // NIL/CLEAR: كلاهما R[a]=nil
      ambiguousNilClear = true;
    }
    return {
      pc, id, op: op || null, line, ambiguousNilClear,
      a: arg(argSlots.a), b: arg(argSlots.b), c: arg(argSlots.c), d: arg(argSlots.d),
    };
  });
}

/* ------------------------------------------------------------------ */
/* تنظيف الكتل: تضمين (inlining) آمن، حذف ميت، طي and/or               */
/* ------------------------------------------------------------------ */

// تعابير جملة واحدة بلا دخول كتل متداخلة أو أجسام closures
function stmtOwnExprs(s) {
  const out = [];
  const push = (e) => { if (e) out.push(e); };
  switch (s.kind) {
    case 'assign':
      s.targets.forEach((t) => { if (t.kind === 'index') { push(t.base); push(t.key); } });
      s.values.forEach(push);
      break;
    case 'expr': push(s.value); break;
    case 'return':
      s.values.forEach(push);
      if (s.pack) { s.pack.items.forEach(push); if (s.pack.tail && s.pack.tail.kind !== 'vararg') push(s.pack.tail); }
      break;
    case 'if': s.branches.forEach((b) => push(b.cond)); break;
    case 'while': push(s.cond); break;
    case 'repeat': push(s.cond); break;
    case 'fornum': push(s.init); push(s.limit); push(s.step); break;
    case 'forin': s.exprs.forEach(push); break;
    default: break;
  }
  return out;
}

function stmtNestedBlocks(s) {
  switch (s.kind) {
    case 'if': {
      const blocks = s.branches.map((b) => b.body);
      if (s.elseBody) blocks.push(s.elseBody);
      return blocks;
    }
    case 'while': return [s.condStmts || [], s.body];
    case 'repeat': return [s.body];
    case 'fornum': case 'forin': case 'do': return [s.body];
    default: return [];
  }
}

function countVarUsesInBlock(stmts, name, includeNested = true) {
  let n = 0;
  for (const s of stmts) {
    for (const e of stmtOwnExprs(s)) n += varUsesInExpr(e, name);
    if (includeNested) for (const b of stmtNestedBlocks(s)) n += countVarUsesInBlock(b, name, true);
  }
  return n;
}

function stmtAssignsVar(s, name) {
  return s.kind === 'assign' && s.targets.some((t) => t.kind === 'var' && t.name === name);
}
function stmtAssignsVarNested(s, name) {
  if (stmtAssignsVar(s, name)) return true;
  return stmtNestedBlocks(s).some((b) => b.some((x) => stmtAssignsVarNested(x, name)));
}
function stmtIsBarrier(s) {
  // جملة قد تغيّر حالة مرئية: استدعاء، كتابة جدول/global، تحكم
  if (s.kind === 'expr' || s.kind === 'return') return true;
  if (['if', 'while', 'repeat', 'fornum', 'forin', 'goto', 'break', 'continue'].includes(s.kind)) return true;
  if (s.kind === 'assign') {
    if (s.targets.some((t) => t.kind !== 'var')) return true;
    return s.values.some((v) => !exprPure(v));
  }
  return false;
}

function substituteInStmt(s, name, replacement, opts = {}) {
  const sub = (e) => transformExpr(e, (x) => (x.kind === 'var' && x.name === name ? cloneExpr(replacement) : undefined));
  switch (s.kind) {
    case 'assign':
      s.targets = s.targets.map((t) => (t.kind === 'index' ? E.index(sub(t.base), sub(t.key)) : t));
      s.values = s.values.map(sub);
      break;
    case 'expr': s.value = sub(s.value); break;
    case 'return':
      s.values = s.values.map(sub);
      if (s.pack) s.pack = transformPack(s.pack, (x) => (x.kind === 'var' && x.name === name ? cloneExpr(replacement) : undefined));
      break;
    case 'if': s.branches.forEach((b) => { b.cond = sub(b.cond); }); break;
    case 'while': if (!opts.skipLoopCond) s.cond = sub(s.cond); break;
    case 'repeat': if (!opts.skipLoopCond) s.cond = sub(s.cond); break;
    case 'fornum': s.init = sub(s.init); s.limit = sub(s.limit); if (s.step) s.step = sub(s.step); break;
    case 'forin': s.exprs = s.exprs.map(sub); break;
    default: break;
  }
}

function simplifyCond(e) {
  if (e.kind === 'un' && e.op === 'not') {
    const inner = e.arg;
    if (inner.kind === 'un' && inner.op === 'not') return simplifyCond(inner.arg);
    if (inner.kind === 'bin') {
      const inv = { '==': '~=', '~=': '==', '<': '>=', '>=': '<', '>': '<=', '<=': '>' }[inner.op];
      if (inv) return E.bin(inv, inner.left, inner.right);
    }
    if (inner.kind === 'const') return E.const(!inner.value);
  }
  return e;
}

/*
 * سحب إسنادات سابقة إلى رأس for: init/limit/step أو iter/state/control.
 * آمن لأن تعابير الرأس تُقيّم مرة واحدة قبل الحلقة في Lua كما في الـVM.
 */
function pullIntoForHeader(stmts, idx, headerExprs, loopVarNames) {
  const stmt = stmts[idx];
  for (let h = 0; h < headerExprs.length; h++) {
    const expr = headerExprs[h];
    if (!expr || expr.kind !== 'var') continue;
    const name = expr.name;
    // ابحث عن آخر إسناد قبل الحلقة
    let assignIdx = -1;
    for (let i = idx - 1; i >= 0; i--) {
      if (stmtAssignsVar(stmts[i], name)) { assignIdx = i; break; }
      if (countVarUsesInBlock([stmts[i]], name, false) > 0) break;
    }
    if (assignIdx < 0) continue;
    const assign = stmts[assignIdx];
    if (assign.targets.length !== 1 || assign.values.length !== 1) continue;
    const value = assign.values[0];
    if (value.kind === 'pack') continue;
    // لا حواجز مؤثرة بين الإسناد والحلقة إن كان التعبير غير نقي
    let blocked = false;
    const valueVars = varsReadInExpr(value);
    for (let i = assignIdx + 1; i < idx; i++) {
      if (!exprPure(value) && stmtIsBarrier(stmts[i])) blocked = true;
      for (const v of valueVars) if (stmtAssignsVar(stmts[i], v)) blocked = true;
    }
    if (blocked) continue;
    headerExprs[h] = cloneExpr(value);
    // احذف الإسناد إن لم يُقرأ المتغير في مكان آخر (عدا اسم متغير الحلقة نفسه)
    const readsAfter = countVarUsesInBlock(stmts.slice(idx + 1), name, true);
    const readsInBody = loopVarNames.includes(name) ? 0 : countVarUsesInBlock(stmtNestedBlocks(stmt).flat(), name, true);
    const readsBetween = countVarUsesInBlock(stmts.slice(assignIdx + 1, idx), name, true);
    if (readsAfter === 0 && readsInBody === 0 && readsBetween === 0) {
      stmts.splice(assignIdx, 1);
      return pullIntoForHeader(stmts, idx - 1, headerExprs, loopVarNames);
    }
  }
  return stmts;
}

// إعادة بناء `for k,v in pairs(t)` من نمط TAKE من حزمة استدعاء
function reconstructForInCall(stmts, idx) {
  const stmt = stmts[idx];
  if (stmt.kind !== 'forin' || stmt.exprs.length !== 3) return;
  const names = stmt.exprs.map((e) => (e.kind === 'var' ? e.name : null));
  if (names.some((n) => !n)) return;
  // ابحث عن إسنادات TAKE الثلاثة المتتالية قبل الحلقة
  let packName = null;
  const takeIdx = [];
  for (let part = 1; part <= 3; part++) {
    let found = -1;
    for (let i = idx - 1; i >= 0 && i >= idx - 6; i--) {
      const s = stmts[i];
      if (s.kind === 'assign' && s.targets.length === 1 && s.targets[0].kind === 'var'
        && s.targets[0].name === names[part - 1]
        && s.values.length === 1 && s.values[0].kind === 'index'
        && s.values[0].base.kind === 'var'
        && s.values[0].key.kind === 'const' && s.values[0].key.value === part) {
        found = i;
        if (packName === null) packName = s.values[0].base.name;
        else if (packName !== s.values[0].base.name) return;
        break;
      }
    }
    if (found < 0) return;
    takeIdx.push(found);
  }
  // إسناد الحزمة نفسه: var_pack = table.pack(call) ممثلًا كـpack بتابع استدعاء
  let packIdx = -1;
  for (let i = Math.min(...takeIdx) - 1; i >= 0 && i >= idx - 8; i--) {
    const s = stmts[i];
    if (s.kind === 'assign' && s.targets.length === 1 && s.targets[0].kind === 'var'
      && s.targets[0].name === packName && s.values.length === 1 && s.values[0].kind === 'pack'
      && s.values[0].items.length === 0 && s.values[0].tail && s.values[0].tail.kind === 'call') {
      packIdx = i;
      break;
    }
  }
  if (packIdx < 0) return;
  // الحزمة والمتغيرات الثلاثة لا تُقرأ في مكان آخر
  const rest = stmts.filter((_, i) => i !== idx && i !== packIdx && !takeIdx.includes(i));
  for (const n of [...names, packName]) {
    if (countVarUsesInBlock(rest, n, true) > 0) return;
    if (countVarUsesInBlock(stmtNestedBlocks(stmt).flat(), n, true) > 0) return;
  }
  const callExpr = stmts[packIdx].values[0].tail;
  stmt.exprs = [cloneExpr(callExpr)];
  const remove = new Set([packIdx, ...takeIdx]);
  const kept = stmts.filter((_, i) => !remove.has(i));
  stmts.length = 0;
  stmts.push(...kept);
}

function varsReadInBlock(stmts, into = new Set()) {
  for (const s of stmts) {
    for (const e of stmtOwnExprs(s)) {
      for (const v of varsReadInExpr(e)) into.add(v);
      walkExpr(e, (x) => { if (x.kind === 'closure') x.child.upNames.forEach((u) => into.add(u)); });
    }
    for (const b of stmtNestedBlocks(s)) varsReadInBlock(b, into);
  }
  return into;
}

function cleanupBlock(stmts, opts) {
  // CELL مباشرة في جسم حلقة: local جديد كل تكرار (cell مستقل لكل closure)
  if (opts.directLoopBody) {
    const seenAssign = new Set();
    const seenRead = new Set();
    for (const s of stmts) {
      for (const e of stmtOwnExprs(s)) for (const v of varsReadInExpr(e)) seenRead.add(v);
      if (s.kind === 'assign') {
        for (const t of s.targets) {
          if (t.kind !== 'var') continue;
          if (s.cellDecl && !seenAssign.has(t.name) && !seenRead.has(t.name)) s.localDecl = true;
          seenAssign.add(t.name);
        }
      }
    }
  }
  // تنظيف الكتل المتداخلة أولًا
  const suffixReads = stmts.map((_, i) => varsReadInBlock(stmts.slice(i + 1)));
  for (let stmtIdx = 0; stmtIdx < stmts.length; stmtIdx++) {
    const s = stmts[stmtIdx];
    const outsideReads = new Set([...(opts.outsideReads || []), ...suffixReads[stmtIdx]]);
    if (s.kind === 'while') {
      // متغيرات يحملها الجسم إلى تقييم الشرط التالي: تُقرأ في condStmts
      // قبل إسنادها هناك، أو في تعبير الشرط دون إسناد في condStmts
      const condReads = new Set();
      const condAssigned = new Set();
      for (const cs of s.condStmts || []) {
        for (const v of varsReadInBlock([cs])) if (!condAssigned.has(v)) condReads.add(v);
        if (cs.kind === 'assign') {
          for (const t of cs.targets) if (t.kind === 'var') condAssigned.add(t.name);
        }
      }
      for (const v of varsReadInExpr(s.cond)) if (!condAssigned.has(v)) condReads.add(v);
      s.body = cleanupBlock(s.body, {
        ...opts, directLoopBody: true, isTop: false, inLoop: true,
        outsideReads: new Set([...outsideReads, ...condReads]),
      });
      s.condStmts = cleanupBlock(s.condStmts || [], {
        ...opts, directLoopBody: false, isTop: false, inLoop: true, outsideReads,
      });
      // تضمين إسنادات الشرط في تعبير الشرط إن أمكن
      let changed = true;
      while (changed && s.condStmts.length) {
        changed = false;
        const last = s.condStmts[s.condStmts.length - 1];
        if (last.kind === 'assign' && last.targets.length === 1 && last.targets[0].kind === 'var'
          && last.values.length === 1 && last.values[0].kind !== 'pack') {
          const name = last.targets[0].name;
          if (varUsesInExpr(s.cond, name) >= 1
            && varUsesInExpr(last.values[0], name) === 0
            && countVarUsesInBlock(s.condStmts.slice(0, -1), name, true) === 0
            && countVarUsesInBlock(s.body, name, true) === 0) {
            s.cond = transformExpr(s.cond, (x) => (x.kind === 'var' && x.name === name ? cloneExpr(last.values[0]) : undefined));
            s.condStmts.pop();
            changed = true;
          }
        }
      }
      s.cond = simplifyCond(s.cond);
      continue;
    }
    if (s.kind === 'repeat') {
      s.body = cleanupBlock(s.body, {
        ...opts, directLoopBody: true, isTop: false, inLoop: true,
        outsideReads: new Set([...outsideReads, ...varsReadInExpr(s.cond)]),
      });
      let changed = true;
      while (changed && s.body.length) {
        changed = false;
        const last = s.body[s.body.length - 1];
        if (last.kind === 'assign' && last.targets.length === 1 && last.targets[0].kind === 'var'
          && last.values.length === 1 && last.values[0].kind !== 'pack') {
          const name = last.targets[0].name;
          if (varUsesInExpr(s.cond, name) >= 1
            && varUsesInExpr(last.values[0], name) === 0
            && countVarUsesInBlock(s.body.slice(0, -1), name, true) === 0
            && !s.body.slice(0, -1).some((x) => stmtAssignsVarNested(x, name))) {
            s.cond = transformExpr(s.cond, (x) => (x.kind === 'var' && x.name === name ? cloneExpr(last.values[0]) : undefined));
            s.body.pop();
            changed = true;
          }
        }
      }
      s.cond = simplifyCond(s.cond);
      continue;
    }
    for (const block of stmtNestedBlocks(s)) {
      const isLoopBody = (s.kind === 'while' && block === s.body)
        || ((s.kind === 'fornum' || s.kind === 'forin' || s.kind === 'repeat') && block === s.body);
      const cleaned = cleanupBlock(block, {
        ...opts, directLoopBody: isLoopBody, isTop: false,
        inLoop: opts.inLoop || isLoopBody, outsideReads,
      });
      // استبدل محتوى الكتلة في مكانها (المراجع محفوظة في الجملة)
      block.length = 0;
      block.push(...cleaned);
    }
    if (s.kind === 'if') s.branches.forEach((b) => { b.cond = simplifyCond(b.cond); });
  }

  let list = stmts.slice();
  let progress = true;
  let guard = 0;
  while (progress && guard++ < 50) {
    progress = false;

    // رؤوس for: سحب الإسنادات وإعادة بناء pairs(t)
    for (let i = 0; i < list.length; i++) {
      const s = list[i];
      if (s.kind === 'forin') {
        const before = list.length;
        reconstructForInCall(list, i);
        if (list.length !== before) { progress = true; i = -1; continue; }
        const header = s.exprs.slice();
        pullIntoForHeader(list, i, header, s.vars);
        s.exprs = header;
      } else if (s.kind === 'fornum') {
        const header = [s.init, s.limit, s.step];
        pullIntoForHeader(list, i, header, [s.varName]);
        [s.init, s.limit, s.step] = header;
      }
    }

    // دمج elseif بعد تنظيف جسم else (تعليمات الشرط قد تسبق if الداخلي)
    for (const s of list) {
      if (s.kind === 'if' && s.elseBody && s.elseBody.length === 1 && s.elseBody[0].kind === 'if') {
        s.branches.push(...s.elseBody[0].branches);
        s.elseBody = s.elseBody[0].elseBody;
        progress = true;
      }
    }

    // حذف CLEAR (إسناد nil) ميت في فروع if: أثر تنظيف نطاق المترجم
    for (let i = 0; i < list.length; i++) {
      const s = list[i];
      if (s.kind !== 'if') continue;
      const readsAfter = varsReadInBlock(list.slice(i + 1));
      const strip = (body) => body.filter((x) => {
        if (x.kind === 'assign' && x.targets.length === 1 && x.targets[0].kind === 'var'
          && x.values.length === 1 && x.values[0].kind === 'const' && x.values[0].value === null
          && !opts.nonInlinable.has(x.targets[0].name)
          && !readsAfter.has(x.targets[0].name)) {
          progress = true;
          return false;
        }
        return true;
      });
      s.branches.forEach((b) => { b.body = strip(b.body); });
      if (s.elseBody) s.elseBody = strip(s.elseBody);
    }

    // طي and/or: var_R = var_L; if var_L then var_R = expr end
    for (let i = 0; i + 1 < list.length; i++) {
      const a = list[i];
      const b = list[i + 1];
      if (a.kind !== 'assign' || a.targets.length !== 1 || a.targets[0].kind !== 'var'
        || a.values.length !== 1 || a.values[0].kind !== 'var') continue;
      if (b.kind !== 'if' || b.branches.length !== 1 || (b.elseBody && b.elseBody.length)) continue;
      const body = b.branches[0].body.filter((x) => x.kind !== 'nop');
      if (body.length !== 1) continue;
      const inner = body[0];
      if (inner.kind !== 'assign' || inner.targets.length !== 1 || inner.targets[0].kind !== 'var'
        || inner.targets[0].name !== a.targets[0].name || inner.values.length !== 1) continue;
      const leftName = a.values[0].name;
      const cond = b.branches[0].cond;
      let op = null;
      if (cond.kind === 'var' && cond.name === leftName) op = 'and';
      else if (cond.kind === 'un' && cond.op === 'not' && cond.arg.kind === 'var' && cond.arg.name === leftName) op = 'or';
      if (!op) continue;
      a.values = [E.bin(op, E.var(leftName), inner.values[0])];
      list.splice(i + 1, 1);
      progress = true;
    }
    // طي and/or بصيغة المترجم الكاملة: var_R = var_L;
    //   if not var_L then var_R = expr else var_L = nil end  (CLEAR للفرع)
    // يتحول إلى var_R = var_L or expr فقط إن لم يُقرأ var_L بعدها ولم
    // يكن ملتقطًا (حذف CLEAR لا يغيّر قيمة تراها closures).
    for (let i = 0; i + 1 < list.length; i++) {
      const a = list[i];
      const b = list[i + 1];
      if (a.kind !== 'assign' || a.targets.length !== 1 || a.targets[0].kind !== 'var'
        || a.values.length !== 1 || a.values[0].kind !== 'var') continue;
      const resultName = a.targets[0].name;
      const leftName = a.values[0].name;
      if (resultName === leftName) continue;
      if (opts.capturedNames && opts.capturedNames.has(leftName)) continue;
      if (b.kind !== 'if' || b.branches.length !== 1 || !b.elseBody || b.elseBody.length !== 1) continue;
      const thenBody = b.branches[0].body.filter((x) => x.kind !== 'nop');
      const elseBody = b.elseBody.filter((x) => x.kind !== 'nop');
      if (thenBody.length !== 1 || elseBody.length !== 1) continue;
      const isClearLeft = (x) => x.kind === 'assign' && x.targets.length === 1
        && x.targets[0].kind === 'var' && x.targets[0].name === leftName
        && x.values.length === 1 && x.values[0].kind === 'const' && x.values[0].value === null;
      const isResultAssign = (x) => x.kind === 'assign' && x.targets.length === 1
        && x.targets[0].kind === 'var' && x.targets[0].name === resultName
        && x.values.length === 1 && x.values[0].kind !== 'pack';
      const cond = b.branches[0].cond;
      let op = null;
      let inner = null;
      if (cond.kind === 'un' && cond.op === 'not' && cond.arg.kind === 'var'
        && cond.arg.name === leftName && isResultAssign(thenBody[0]) && isClearLeft(elseBody[0])) {
        op = 'or'; inner = thenBody[0];
      } else if (cond.kind === 'var' && cond.name === leftName
        && isResultAssign(thenBody[0]) && isClearLeft(elseBody[0])) {
        op = 'and'; inner = thenBody[0];
      }
      if (!op) continue;
      if (countVarUsesInBlock(list.slice(i + 2), leftName, true) > 0) continue;
      if (opts.outsideReads && opts.outsideReads.has(leftName)) continue;
      a.values = [E.bin(op, E.var(leftName), inner.values[0])];
      list.splice(i + 1, 1);
      progress = true;
    }

    // تضمين إسناد وحيد الاستعمال في نفس الكتلة
    for (let i = 0; i < list.length; i++) {
      const s = list[i];
      if (s.kind !== 'assign' || s.targets.length !== 1 || s.targets[0].kind !== 'var'
        || s.values.length !== 1) continue;
      const name = s.targets[0].name;
      if (opts.nonInlinable.has(name)) continue;
      const value = s.values[0];
      if (value.kind === 'pack' || value.kind === 'closure') continue;
      if (varUsesInExpr(value, name) > 0) continue; // إسناد حالة: var = var + 1
      if (opts.inLoop) {
        // حذف الإسناد داخل حلقة غير آمن إن قُرئ المتغير قبل الإسناد في
        // الكتلة (تكرار سابق) أو خارجها (شرط/بعد الحلقة)
        if (opts.outsideReads && opts.outsideReads.has(name)) continue;
        if (countVarUsesInBlock(list.slice(0, i), name, true) > 0) continue;
      }
      const isConst = value.kind === 'const';
      // مواضع الاستعمال في الجمل التالية (نفس الكتلة، بلا متداخلة إلا للثوابت)
      let useStmt = -1;
      let useCount = 0;
      let nestedUses = 0;
      for (let j = i + 1; j < list.length; j++) {
        if (stmtAssignsVarNested(list[j], name)) {
          // استعمال في RHS إعادة إسناد علوية نفسها يخص القيمة الحالية
          if (stmtAssignsVar(list[j], name)) {
            for (const e of stmtOwnExprs(list[j])) {
              const n = varUsesInExpr(e, name);
              if (n) { useCount += n; useStmt = j; }
            }
          }
          break;
        }
        for (const e of stmtOwnExprs(list[j])) {
          const n = varUsesInExpr(e, name);
          if (n) { useCount += n; useStmt = j; }
        }
        for (const block of stmtNestedBlocks(list[j])) nestedUses += countVarUsesInBlock(block, name, true);
      }
      if (useCount === 0 && nestedUses === 0) continue;
      // قراءة خارج هذه الكتلة (بعد if مثلًا) تعني أن حذف الإسناد يتركها nil
      if (opts.outsideReads && opts.outsideReads.has(name)) continue;
      if (!isConst && (useCount !== 1 || nestedUses > 0)) continue;
      // إعادة إسناد المتغير في أي مكان لاحق (متداخلًا خصوصًا داخل حلقة)
      // تجعل تضمين الثابت في كتل متداخلة غير آمن: القيمة قد تتغير
      const reassignedNested = list.slice(i + 1).some((x) =>
        stmtNestedBlocks(x).some((b) => b.some((y) => stmtAssignsVarNested(y, name))));
      if (isConst && reassignedNested && nestedUses > 0 && useCount === 0) continue;
      // حواجز بين الإسناد والاستعمال
      const valueVars = varsReadInExpr(value);
      let blocked = false;
      if (!isConst) {
        for (let j = i + 1; j < useStmt; j++) {
          if (stmtIsBarrier(list[j]) && !exprPure(value)) blocked = true;
          if (stmtIsBarrier(list[j]) && [...valueVars].some((v) => opts.cellVars.has(v))) blocked = true;
          for (const v of valueVars) if (stmtAssignsVarNested(list[j], v)) blocked = true;
          if (stmtAssignsVarNested(list[j], name)) blocked = true;
        }
      }
      if (!isConst && (list[useStmt].kind === 'while' || list[useStmt].kind === 'repeat')
        && [...valueVars].some((v) => stmtAssignsVarNested(list[useStmt], v))) blocked = true;
      if (blocked) continue;
      if (isConst) {
        // الثوابت تُضمّن في الاستعمالات قبل أول إعادة إسناد؛ الاستعمالات
        // المتداخلة فقط إن لم يُعاد إسناد المتغير في أي كتلة متداخلة لاحقة
        let substituted = false;
        for (let j = i + 1; j < list.length; j++) {
          if (stmtAssignsVar(list[j], name)) {
            substituteInStmt(list[j], name, value); // قراءة في RHS إعادة الإسناد نفسها
            break;
          }
          substituteInStmt(list[j], name, value, { skipLoopCond: reassignedNested });
          substituted = true;
          if (!reassignedNested) {
            for (const block of stmtNestedBlocks(list[j])) substituteInBlock(block, name, value);
          }
          if (stmtNestedBlocks(list[j]).some((b) => b.some((y) => stmtAssignsVarNested(y, name)))) break;
        }
        // لا نحذف الإسناد إن بقيت استعمالات قبل أول إعادة إسناد لم تُستبدل
        let segmentEnd = list.length;
        for (let j = i + 1; j < list.length; j++) {
          if (stmtAssignsVar(list[j], name)) { segmentEnd = j; break; }
        }
        const remainingUses = countVarUsesInBlock(list.slice(i + 1, segmentEnd), name, true);
        if (remainingUses > 0) continue;
        void substituted;
      } else {
        substituteInStmt(list[useStmt], name, value);
      }
      list.splice(i, 1);
      progress = true;
      break;
    }
    if (progress) continue;

    // حذف إسناد nil ميت (يُعاد إسناده قبل أي قراءة) وإسناد نقي مُستبدل
    for (let i = 0; i < list.length; i++) {
      const s = list[i];
      if (s.kind !== 'assign' || s.targets.length !== 1 || s.targets[0].kind !== 'var'
        || s.values.length !== 1) continue;
      const name = s.targets[0].name;
      if (opts.nonInlinable.has(name)) continue;
      const value = s.values[0];
      const isNil = value.kind === 'const' && value.value === null;
      if (!isNil && !exprPure(value)) continue;
      // جداول وسلاسل وclosures ميتة تُبقى: قد تكون locals مقصودة في الأصل
      const keepIfDead = value.kind === 'table' || value.kind === 'closure'
        || value.kind === 'global'
        || (value.kind === 'const' && typeof value.value === 'string');
      const neverRead = !(opts.allVarReads && opts.allVarReads.has(name)) || !!opts.isTop;
      let dead = false;
      for (let j = i + 1; j < list.length; j++) {
        if (countVarUsesInBlock([list[j]], name, true) > 0) break;
        if (stmtAssignsVar(list[j], name)) { dead = true; break; }
        if (j === list.length - 1 && !keepIfDead && neverRead) dead = true;
      }
      if (list.length === i + 1 && !keepIfDead && neverRead) dead = true;
      if (dead) {
        list.splice(i, 1);
        progress = true;
        break;
      }
    }
  }
  return list.filter((s) => s.kind !== 'nop');
}

function substituteInBlock(stmts, name, value) {
  for (const s of stmts) {
    substituteInStmt(s, name, value);
    for (const block of stmtNestedBlocks(s)) substituteInBlock(block, name, value);
  }
}

/* ------------------------------------------------------------------ */
/* تجميل الناتج: أسماء دلالية بدليل، طيّ guards، حذف aliases ميتة       */
/*                                                                     */
/* الأسماء المستنتجة ليست الأسماء الأصلية المدّعاة: كل اسم يأتي من     */
/* دليل صريح في الكود المرفوع نفسه (GetService("Players")، خاصية      */
/* .LocalPlayer، مفتاح تخزين t.ShadowProtection، اسم proto، سلسلة     */
/* تسجيل مجاورة لدالة). عند التعارض أو إعادة استعمال السجل لقيمة أخرى  */
/* يبقى var_N (fail-closed)، والباقي يُعاد ترقيمه باتساق.              */
/* ------------------------------------------------------------------ */

const STABLE_GLOBALS = new Set([
  'print', 'warn', 'game', 'workspace', 'script', 'pairs', 'ipairs', 'next',
  'type', 'typeof', 'tostring', 'tonumber', 'select', 'require', 'Instance',
  'Enum', 'Vector3', 'Vector2', 'CFrame', 'Color3', 'UDim2', 'UDim', 'task',
  'math', 'table', 'string', 'coroutine', 'os', 'debug', 'buffer', 'bit32',
  'getfenv', 'setfenv', 'loadstring', 'unpack', 'pcall', 'xpcall', 'error',
  'assert', 'setmetatable', 'getmetatable', 'rawget', 'rawset', 'rawequal',
  'tick', 'time', 'wait', 'spawn', 'delay', 'shared', '_G',
]);
const NAMED_ARG_METHODS = new Set([
  'GetService', 'WaitForChild', 'FindFirstChild', 'FindFirstAncestor',
  'FindFirstChildOfClass', 'FindFirstAncestorOfClass', 'WaitForChildOfClass',
  'GetAttribute', 'FindFirstChildWhichIsA', 'FindFirstAncestorWhichIsA',
]);
const KNOWN_RETURN_NAMES = {
  GetMouse: 'Mouse',
  GetPlayerFromCharacter: 'Player',
  Connect: 'Connection',
  GetChildren: 'children',
  GetDescendants: 'descendants',
  GetPlayers: 'playerList',
  GetTagged: 'tagged',
  GetWaypoints: 'waypoints',
};
const PROPERTY_NAME_STOPLIST = new Set(['n', '__index', '__newindex', '__call', '__metatable']);
const PROTO_NAME_STOPLIST = new Set(['main', 'chunk', 'root', 'unnamed', 'script']);

const isVarN = (name) => /^var_\d+(?:_p\d+)?$/.test(name || '');

function exprStructKey(e) {
  if (!e || typeof e !== 'object') return String(e);
  switch (e.kind) {
    case 'var': return `v:${e.name}`;
    case 'global': return `g:${e.name}`;
    case 'const': return `c:${typeof e.value}:${String(e.value)}`;
    case 'index': return `i(${exprStructKey(e.base)},${exprStructKey(e.key)})`;
    case 'call': return e.method
      ? `m(${exprStructKey(e.method.base)}:${e.method.name})`
      : `f(${exprStructKey(e.func)})`;
    default: return e.kind;
  }
}
const isPureBase = (e) => e && (e.kind === 'var' || e.kind === 'global'
  || (e.kind === 'index' && isPureBase(e.base)
    && e.key.kind === 'const' && typeof e.key.value === 'string'));

// تحويل تعابير جملة واحدة (لا أجسام closures) مع إعادة الإسناد
function mapStmtOwnExprs(s, fn) {
  const map = (e) => (e ? transformExpr(e, fn) : e);
  switch (s.kind) {
    case 'assign':
      s.targets = s.targets.map((t) => (t.kind === 'index' ? E.index(map(t.base), map(t.key)) : t));
      s.values = s.values.map(map);
      break;
    case 'expr': s.value = map(s.value); break;
    case 'return':
      s.values = s.values.map(map);
      if (s.pack) s.pack = transformPack(s.pack, fn);
      break;
    case 'if': s.branches.forEach((b) => { b.cond = map(b.cond); }); break;
    case 'while': case 'repeat': s.cond = map(s.cond); break;
    case 'fornum': s.init = map(s.init); s.limit = map(s.limit); if (s.step) s.step = map(s.step); break;
    case 'forin': s.exprs = s.exprs.map(map); break;
    default: break;
  }
}
function mapBlockExprs(stmts, fn) {
  for (const s of stmts) {
    mapStmtOwnExprs(s, fn);
    for (const b of stmtNestedBlocks(s)) mapBlockExprs(b, fn);
  }
}
function eachStmtInBlock(stmts, fn, depth = 0) {
  stmts.forEach((s, i) => {
    fn(s, stmts, i, depth);
    for (const b of stmtNestedBlocks(s)) eachStmtInBlock(b, fn, depth + 1);
  });
}
// أسماء ملتقطة من closures مباشرة في هذا الـproto
function capturedNames(stmts, into = new Set()) {
  eachStmtInBlock(stmts, (s) => {
    for (const e of stmtOwnExprs(s)) {
      walkExpr(e, (x) => { if (x.kind === 'closure') x.child.upNames.forEach((u) => into.add(u)); });
    }
  });
  return into;
}
function collectTreeIdents(stmts, into = new Set()) {
  eachStmtInBlock(stmts, (s) => {
    if (s.kind === 'fornum') into.add(s.varName);
    if (s.kind === 'forin') s.vars.forEach((v) => into.add(v));
    if (s.kind === 'assign') {
      s.targets.forEach((t) => { if (t.kind === 'var' || t.kind === 'global') into.add(t.name); });
    }
    for (const e of stmtOwnExprs(s)) {
      walkExpr(e, (x) => {
        if (x.kind === 'var' || x.kind === 'global') into.add(x.name);
        if (x.kind === 'closure') {
          x.child.paramNames.forEach((p) => into.add(p));
          x.child.upNames.forEach((u) => into.add(u));
          (x.child.declaredVars || []).forEach((d) => into.add(d));
          collectTreeIdents(x.child.stmts, into);
        }
      });
    }
  });
  return into;
}
function collectAssignments(stmts) {
  const byName = new Map();
  eachStmtInBlock(stmts, (s, block, index, depth) => {
    if (s.kind !== 'assign') return;
    for (const t of s.targets) {
      if (t.kind !== 'var') continue;
      if (!byName.has(t.name)) byName.set(t.name, []);
      byName.get(t.name).push({
        stmt: s, block, index, depth,
        value: s.targets.length === 1 && s.values.length === 1 ? s.values[0] : null,
        multi: s.targets.length !== 1 || s.values.length !== 1,
      });
    }
  });
  return byName;
}
function readCounts(stmts) {
  const counts = new Map();
  eachStmtInBlock(stmts, (s) => {
    for (const e of stmtOwnExprs(s)) {
      walkExpr(e, (x) => { if (x.kind === 'var') counts.set(x.name, (counts.get(x.name) || 0) + 1); });
    }
  });
  return counts;
}
function removeStmt(block, stmt) {
  const i = block.indexOf(stmt);
  if (i >= 0) block.splice(i, 1);
  return i >= 0;
}

/* إعادة تسمية في كتلة؛ الأسماء الملتقطة تنتشر لأجسام closures فقط */
function renameInBlock(stmts, map, opts = {}) {
  if (!map.size) return;
  for (const s of stmts) {
    const isLoop = s.kind === 'fornum' || s.kind === 'forin';
    const loopVars = s.kind === 'fornum' ? [s.varName] : (s.kind === 'forin' ? s.vars : []);
    mapStmtOwnExprs(s, (x) => {
      if (x.kind === 'var' && map.has(x.name)) return E.var(map.get(x.name), x.reg);
      if (x.kind === 'closure') {
        const sub = new Map([...map].filter(([old]) => x.child.upNames.includes(old)));
        if (sub.size) renameInProtoTree(x.child, sub);
      }
      return undefined;
    });
    if (s.kind === 'assign') {
      s.targets.forEach((t) => { if (t.kind === 'var' && map.has(t.name)) t.name = map.get(t.name); });
    }
    if (isLoop && opts.includeLoopVars) {
      if (s.kind === 'fornum' && map.has(s.varName)) s.varName = map.get(s.varName);
      if (s.kind === 'forin') s.vars = s.vars.map((v) => map.get(v) || v);
    }
    for (const b of stmtNestedBlocks(s)) {
      let subMap = map;
      if (isLoop && opts.skipLoopShadow && loopVars.some((v) => map.has(v))) {
        subMap = new Map([...map].filter(([old]) => !loopVars.includes(old)));
      }
      renameInBlock(b, subMap, opts);
    }
  }
}
function renameInProtoTree(proto, map) {
  proto.upNames = proto.upNames.map((u) => map.get(u) || u);
  if (proto.declaredVars) proto.declaredVars = proto.declaredVars.map((d) => map.get(d) || d);
  renameInBlock(proto.stmts, map, { includeLoopVars: true });
}

/* call على شكل base.Name(base, ...) -> base:Name(...) */
function methodSugar(stmts, stats) {
  mapBlockExprs(stmts, (x) => {
    if (x.kind !== 'call' || x.method) return undefined;
    const f = x.func;
    if (!f || f.kind !== 'index' || f.key.kind !== 'const'
      || typeof f.key.value !== 'string' || !isIdent(f.key.value)) return undefined;
    if (!x.args.length || !isPureBase(f.base)) return undefined;
    if (exprStructKey(x.args[0]) !== exprStructKey(f.base)) return undefined;
    stats.methodCalls++;
    return E.call(null, x.args.slice(1), { method: { base: f.base, name: f.key.value } });
  });
}

/* حذف إسناد ذاتي var_N = var_N (أثر CELL من نفس السجل): no-op في Lua
 * ما دام ليس إعلان local يقرأ نطاقًا خارجيًا. */
function removeSelfAssigns(stmts, ctx) {
  const walk = (block) => {
    for (let i = block.length - 1; i >= 0; i--) {
      const s = block[i];
      for (const b of stmtNestedBlocks(s)) walk(b);
      if (s.kind === 'assign' && !s.localDecl && !s.funcDef
        && s.targets.length === 1 && s.values.length === 1
        && s.targets[0].kind === 'var' && isVarN(s.targets[0].name)
        && s.values[0].kind === 'var' && s.values[0].name === s.targets[0].name) {
        block.splice(i, 1);
        ctx.stats.deadRemoved++;
      }
    }
  };
  walk(stmts);
}

/*
 * طيّ حزمة استدعاء + TAKEs متتالية إلى إسناد متعدد:
 *   local var_p = table.pack(pcall(f)); local var_a = var_p[1];
 *   local var_b = var_p[2]   ->   local var_a, var_b = pcall(f)
 * هذا شكل المترجم لأي استدعاء متعدد النتائج (count > 1: pack + TAKE).
 * fail-closed: فهارس متصلة من 1، الحزمة لا تُقرأ في أي مكان آخر،
 * لا التقاط للحزمة، والإسنادات متتالية في نفس الكتلة بلا حواجز.
 */
function foldPackTakes(stmts, ctx) {
  const reads = readCounts(stmts);
  const captured = capturedNames(stmts);
  const walk = (block) => {
    for (const s of block) for (const b of stmtNestedBlocks(s)) walk(b);
    for (let i = 0; i < block.length; i++) {
      const s = block[i];
      if (s.kind !== 'assign' || s.targets.length !== 1 || s.targets[0].kind !== 'var'
        || s.values.length !== 1) continue;
      const packName = s.targets[0].name;
      if (!isVarN(packName) || captured.has(packName)) continue;
      const v = s.values[0];
      if (!v || v.kind !== 'pack' || v.items.length !== 0 || !v.tail) continue;
      if (v.tail.kind !== 'call' && v.tail.kind !== 'vararg') continue;
      // TAKEs متتالية مباشرة بعد إسناد الحزمة
      const takes = [];
      for (let j = i + 1; j < block.length; j++) {
        const t = block[j];
        if (t.kind === 'assign' && t.targets.length === 1 && t.targets[0].kind === 'var'
          && isVarN(t.targets[0].name) && t.targets[0].name !== packName
          && t.values.length === 1 && t.values[0].kind === 'index'
          && t.values[0].base.kind === 'var' && t.values[0].base.name === packName
          && t.values[0].key.kind === 'const' && isInt(t.values[0].key.value)) {
          takes.push({ stmt: t, index: t.values[0].key.value, name: t.targets[0].name });
        } else break;
      }
      if (!takes.length) continue;
      const indices = takes.map((t) => t.index).sort((x, y) => x - y);
      if (!indices.every((x, k) => x === k + 1)) continue; // فجوات: لا طيّ
      if (new Set(takes.map((t) => t.name)).size !== takes.length) continue;
      // الحزمة لا تُقرأ إلا في هذه الـTAKEs
      if ((reads.get(packName) || 0) !== takes.length) continue;
      const ordered = takes.slice().sort((x, y) => x.index - y.index);
      s.targets = ordered.map((t) => E.var(t.name));
      s.values = [v.tail];
      if (takes.some((t) => t.stmt.localDecl)) s.localDecl = true;
      block.splice(i + 1, takes.length);
      ctx.stats.packFolds++;
    }
  };
  walk(stmts);
}

/*
 * تعميم طيّ الحزمة: قراءات الفهرس قد تُضمّن مباشرة في الاستعمال
 * (return var_p[1], var_p[2]) قبل مرحلة التجميل، فلا توجد TAKEs.
 *   local var_p = table.pack(pcall(f)); print(var_p[1], var_p[2])
 *     -> local success, result = pcall(f); print(success, result)
 * fail-closed: كل قراءات الحزمة فهارس ثابتة 1..4 في جمل لاحقة من نفس
 * الكتلة فقط، إسناد وحيد للحزمة، لا التقاط، لا goto/labels في الـproto.
 */
function foldPackReads(stmts, ctx) {
  if (blockHasGotoOrLabel(stmts)) return;
  const reads = readCounts(stmts);
  const captured = capturedNames(stmts);
  const assigns = collectAssignments(stmts);
  const idents = collectTreeIdents(stmts);
  let maxVar = 0;
  for (const id of idents) {
    const m = /^var_(\d+)$/.exec(id);
    if (m) maxVar = Math.max(maxVar, Number(m[1]));
  }
  const freshName = () => {
    let name;
    do { name = `var_${++maxVar}`; } while (idents.has(name));
    idents.add(name);
    return name;
  };
  const walk = (block) => {
    for (const s of block) for (const b of stmtNestedBlocks(s)) walk(b);
    for (let i = 0; i < block.length; i++) {
      const s = block[i];
      if (s.kind !== 'assign' || s.targets.length !== 1 || s.targets[0].kind !== 'var'
        || s.values.length !== 1) continue;
      const packName = s.targets[0].name;
      if (!isVarN(packName) || captured.has(packName)) continue;
      if ((assigns.get(packName) || []).length !== 1) continue;
      const v = s.values[0];
      if (!v || v.kind !== 'pack' || v.items.length !== 0 || !v.tail) continue;
      if (v.tail.kind !== 'call' && v.tail.kind !== 'vararg') continue;
      const following = block.slice(i + 1);
      const totalReads = reads.get(packName) || 0;
      if (!totalReads) continue;
      if (countVarUsesInBlock(following, packName, true) !== totalReads) continue;
      // كل القراءات فهارس ثابتة صغيرة
      const indices = new Set();
      let ok = true;
      const scan = (e) => {
        if (!e || typeof e !== 'object') return;
        if (e.kind === 'index' && e.base.kind === 'var' && e.base.name === packName) {
          if (e.key.kind === 'const' && isInt(e.key.value)
            && e.key.value >= 1 && e.key.value <= 4) indices.add(e.key.value);
          else ok = false;
          scan(e.key);
          return;
        }
        if (e.kind === 'var' && e.name === packName) { ok = false; return; }
        if (e.kind === 'closure') return; // الالتقاط مستبعد أعلاه
        for (const key of Object.keys(e)) {
          const val = e[key];
          if (Array.isArray(val)) val.forEach(scan);
          else if (val && typeof val === 'object' && val.kind) scan(val);
        }
      };
      const scanBlock = (blk) => {
        for (const st of blk) {
          for (const e of stmtOwnExprs(st)) scan(e);
          if (st.kind === 'assign') {
            for (const t of st.targets) if (t.kind === 'index') { scan(t.base); scan(t.key); }
          }
          for (const b of stmtNestedBlocks(st)) scanBlock(b);
        }
      };
      scanBlock(following);
      if (!ok || !indices.has(1)) continue; // بلا فهرس 1: لا متغيرات وهمية
      const count = Math.max(...indices);
      const names = Array.from({ length: count }, () => freshName());
      mapBlockExprs(following, (x) => {
        if (x.kind === 'index' && x.base.kind === 'var' && x.base.name === packName
          && x.key.kind === 'const' && isInt(x.key.value)) {
          return E.var(names[x.key.value - 1]);
        }
        return undefined;
      });
      s.targets = names.map((n) => E.var(n));
      s.values = [v.tail];
      s.localDecl = true;
      ctx.stats.packFolds++;
    }
  };
  walk(stmts);
}

/* حذف alias لglobal ثابت وحيد الإسناد + إسنادات ميتة مكررة التقييم */
function eliminateAliasesAndDead(stmts, ctx) {
  const { stats } = ctx;
  let changed = true;
  let rounds = 0;
  while (changed && rounds++ < 12) {
    changed = false;
    const assigns = collectAssignments(stmts);
    const reads = readCounts(stmts);
    const captured = capturedNames(stmts);
    const assignedGlobals = new Set();
    eachStmtInBlock(stmts, (s) => {
      if (s.kind === 'assign') s.targets.forEach((t) => { if (t.kind === 'global') assignedGlobals.add(t.name); });
    });

    // alias: var_N = <stable global> وحيد، غير ملتقط، والglobal لا يُسند
    // تُعالج دفعة واحدة حتى لا تصبح الكلفة تربيعية في protos كبيرة
    const aliasMap = new Map();
    const aliasStmts = [];
    for (const [name, list] of assigns) {
      if (!isVarN(name) || list.length !== 1 || captured.has(name)) continue;
      if (ctx.upNames.includes(name) || ctx.paramNames.includes(name)) continue;
      const a = list[0];
      if (!a.value || a.value.kind !== 'global') continue;
      if (!STABLE_GLOBALS.has(a.value.name) || assignedGlobals.has(a.value.name)) continue;
      if (a.stmt.cellDecl) continue;
      aliasMap.set(name, a.value.name);
      aliasStmts.push(a);
    }
    if (aliasMap.size) {
      mapBlockExprs(stmts, (x) => (x.kind === 'var' && aliasMap.has(x.name)
        ? E.global(aliasMap.get(x.name)) : undefined));
      for (const a of aliasStmts) removeStmt(a.block, a.stmt);
      stats.aliasesRemoved += aliasMap.size;
      changed = true;
      continue;
    }

    // ميت: لا قراءات ولا التقاط، وكل إسناداته قابلة للحذف بأمان
    const methodKeys = new Set();
    const stringConstsElsewhere = new Map();
    eachStmtInBlock(stmts, (s) => {
      for (const e of stmtOwnExprs(s)) {
        walkExpr(e, (x) => {
          if (x.kind === 'call' && x.method) methodKeys.add(`${exprStructKey(x.method.base)}:${x.method.name}`);
          if (x.kind === 'const' && typeof x.value === 'string') {
            stringConstsElsewhere.set(x.value, (stringConstsElsewhere.get(x.value) || 0) + 1);
          }
          if (x.kind === 'table') {
            x.entries.forEach((en) => {
              if (en.key && en.key.kind === 'const' && typeof en.key.value === 'string') {
                stringConstsElsewhere.set(en.key.value, (stringConstsElsewhere.get(en.key.value) || 0) + 1);
              }
            });
          }
        });
      }
    });
    for (const [name, list] of assigns) {
      if (!isVarN(name) || captured.has(name)) continue;
      if (ctx.upNames.includes(name) || ctx.paramNames.includes(name)) continue;
      if ((reads.get(name) || 0) > 0) continue;
      const removable = list.every((a) => {
        if (!a.value || a.stmt.cellDecl) return false;
        const v = a.value;
        if (v.kind === 'global' || v.kind === 'var') return true;
        if (v.kind === 'const') {
          if (typeof v.value !== 'string') return true;
          // سلسلة ميتة تُحذف فقط إن بقيت نسختها في مكان آخر من الناتج
          return (stringConstsElsewhere.get(v.value) || 0) >= 2;
        }
        if (v.kind === 'index' && v.key.kind === 'const' && typeof v.key.value === 'string'
          && isPureBase(v.base)) {
          // جلب طريقة ميت: نفس base:key يُستدعى كطريقة في مكان آخر،
          // فالحذف يزيل تقييمًا مكررًا أحدثه المترجم لا الأصل
          return methodKeys.has(`${exprStructKey(v.base)}:${v.key.value}`);
        }
        return exprPure(v) && v.kind !== 'table' && v.kind !== 'closure';
      });
      if (!removable) continue;
      for (const a of list) removeStmt(a.block, a.stmt);
      stats.deadRemoved += list.length;
      changed = true;
      break;
    }
  }
}

/* طيّ closure وحيد الاستعمال داخل مفتاح تخزينه: {Name = function...} */
function foldStoredClosures(stmts, ctx) {
  const { stats } = ctx;
  let changed = true;
  let rounds = 0;
  while (changed && rounds++ < 8) {
    changed = false;
    const assigns = collectAssignments(stmts);
    const reads = readCounts(stmts);
    const captured = capturedNames(stmts);
    for (const [name, list] of assigns) {
      if (!isVarN(name) || list.length !== 1 || (reads.get(name) || 0) !== 1) continue;
      if (ctx.upNames.includes(name) || ctx.paramNames.includes(name)) continue;
      const a = list[0];
      if (!a.value || a.value.kind !== 'closure') continue;
      if (a.value.child.upNames.includes(name)) continue; // recursion: يبقى اسمًا
      if (captured.has(name)) continue;
      let folded = false;
      eachStmtInBlock(stmts, (s) => {
        if (folded || s === a.stmt) return;
        if (s.kind === 'assign' && s.targets.length === 1 && s.targets[0].kind === 'index'
          && s.targets[0].key.kind === 'const' && typeof s.targets[0].key.value === 'string'
          && isIdent(s.targets[0].key.value)
          && s.values.length === 1 && s.values[0].kind === 'var' && s.values[0].name === name) {
          s.values = [a.value];
          folded = true;
          return;
        }
        for (const e of stmtOwnExprs(s)) {
          walkExpr(e, (x) => {
            if (folded || x.kind !== 'table') return;
            for (const en of x.entries) {
              if (en.key && en.key.kind === 'const' && typeof en.key.value === 'string'
                && isIdent(en.key.value) && en.value && en.value.kind === 'var'
                && en.value.name === name) {
                en.value = a.value;
                folded = true;
              }
            }
          });
        }
      });
      if (folded) {
        removeStmt(a.block, a.stmt);
        stats.storedClosuresFolded++;
        changed = true;
        break;
      }
    }
  }
}

/* ---------------- طيّ guards وبنية if ---------------- */

function blockHasGotoOrLabel(stmts) {
  let found = false;
  eachStmtInBlock(stmts, (s) => { if (s.kind === 'goto' || s.kind === 'label') found = true; });
  return found;
}
function directLocalDeclNames(stmts) {
  const names = new Set();
  for (const s of stmts) {
    if (s.kind === 'assign' && s.localDecl) {
      s.targets.forEach((t) => { if (t.kind === 'var') names.add(t.name); });
    }
  }
  return names;
}
function namesUsedIn(stmts) {
  const names = new Set();
  eachStmtInBlock(stmts, (s) => {
    if (s.kind === 'assign') s.targets.forEach((t) => { if (t.kind === 'var') names.add(t.name); });
    if (s.kind === 'fornum') names.add(s.varName);
    if (s.kind === 'forin') s.vars.forEach((v) => names.add(v));
    for (const e of stmtOwnExprs(s)) for (const v of varsReadInExpr(e)) names.add(v);
  });
  return names;
}
const isExitStmt = (s) => s && (s.kind === 'return' || s.kind === 'break' || s.kind === 'continue');
const negateCond = (cond) => simplifyCond(E.un('not', cond));
const isGuardExit = (s) => s && s.kind === 'if' && s.branches.length === 1
  && (!s.elseBody || !s.elseBody.length)
  && s.branches[0].body.length === 1 && isExitStmt(s.branches[0].body[0]);

function structureGuards(stmts, ctx, isTop) {
  // الكتل المتداخلة أولًا
  for (const s of stmts) {
    for (const b of stmtNestedBlocks(s)) {
      const cleaned = structureGuards(b, ctx, false);
      b.length = 0;
      b.push(...cleaned);
    }
  }
  let list = stmts.slice();
  let changed = true;
  let guard = 0;
  while (changed && guard++ < 40) {
    changed = false;
    for (let i = 0; i < list.length; i++) {
      const s = list[i];
      if (s.kind !== 'if' || s.branches.length !== 1) continue;
      const branch = s.branches[0];
      const elseBody = s.elseBody || [];
      const following = list.slice(i + 1);
      const leakOk = (body) => {
        if (blockHasGotoOrLabel(body)) return false;
        const declared = directLocalDeclNames(body);
        if (!declared.size) return true;
        const usedAfter = namesUsedIn(following);
        return [...declared].every((n) => !usedAfter.has(n));
      };

      // if A then if B then body end end -> if A and B then body end
      if (!elseBody.length && branch.body.length === 1) {
        const inner = branch.body[0];
        if (inner.kind === 'if' && inner.branches.length === 1
          && (!inner.elseBody || !inner.elseBody.length)) {
          const sameCond = exprStructKey(branch.cond) === exprStructKey(inner.branches[0].cond);
          branch.cond = sameCond ? branch.cond
            : simplifyCond(E.bin('and', branch.cond, inner.branches[0].cond));
          branch.body = inner.branches[0].body;
          ctx.stats.guardsFolded++;
          changed = true;
          break;
        }
      }
      // if A then body else <exit> end -> if not A then <exit> end; body
      if (elseBody.length === 1 && isExitStmt(elseBody[0]) && branch.body.length
        && leakOk(branch.body)) {
        const guardStmt = {
          kind: 'if',
          branches: [{ cond: negateCond(branch.cond), body: elseBody }],
          elseBody: [],
        };
        list.splice(i, 1, guardStmt, ...branch.body);
        ctx.stats.guardsFolded++;
        changed = true;
        break;
      }
      // if A then <exit> else body end -> if A then <exit> end; body
      if (branch.body.length === 1 && isExitStmt(branch.body[0]) && elseBody.length
        && leakOk(elseBody)) {
        const guardStmt = {
          kind: 'if',
          branches: [{ cond: branch.cond, body: branch.body }],
          elseBody: [],
        };
        list.splice(i, 1, guardStmt, ...elseBody);
        ctx.stats.guardsFolded++;
        changed = true;
        break;
      }
      // if A then else body end -> if not A then body end
      if (!branch.body.length && elseBody.length) {
        branch.cond = negateCond(branch.cond);
        branch.body = elseBody;
        s.elseBody = [];
        ctx.stats.guardsFolded++;
        changed = true;
        break;
      }
      // if فارغ بشرط نقي يُحذف
      if (!branch.body.length && !elseBody.length && exprPure(branch.cond)) {
        list.splice(i, 1);
        changed = true;
        break;
      }
      // آخر جملة في جسم الدالة: if A then <body> end -> guard + body
      // (السقوط بعدها return ضمني، فالمعنى محفوظ)
      if (isTop && i === list.length - 1 && !elseBody.length && branch.body.length
        && (branch.body.length >= 2 || branch.body.some((x) => x.kind === 'if' || x.kind === 'return'))
        && !blockHasGotoOrLabel(branch.body)) {
        const guardStmt = {
          kind: 'if',
          branches: [{ cond: negateCond(branch.cond), body: [{ kind: 'return', values: [] }] }],
          elseBody: [],
        };
        list.splice(i, 1, guardStmt, ...branch.body);
        ctx.stats.guardsFolded++;
        changed = true;
        break;
      }
    }
    if (changed) continue;
    // guards مكررة متتالية بنفس الشرط والخروج
    for (let i = 0; i + 1 < list.length; i++) {
      const a = list[i];
      const b = list[i + 1];
      if (isGuardExit(a) && isGuardExit(b)
        && a.branches[0].body[0].kind === b.branches[0].body[0].kind
        && exprStructKey(a.branches[0].cond) === exprStructKey(b.branches[0].cond)
        && (a.branches[0].cond.kind === 'var' || isPureBase(a.branches[0].cond)
          || (a.branches[0].cond.kind === 'un' && a.branches[0].cond.arg.kind === 'var'))) {
        list.splice(i + 1, 1);
        ctx.stats.guardsFolded++;
        changed = true;
        break;
      }
    }
  }
  return list;
}

/* تحويل أول إسناد علوي إلى local وإسقاطه من إعلان الرأس */
function convertFirstAssignsToLocal(stmts, declaredVars, ctx) {
  const captured = capturedNames(stmts);
  const loopVarNames = new Set();
  eachStmtInBlock(stmts, (s) => {
    if (s.kind === 'fornum') loopVarNames.add(s.varName);
    if (s.kind === 'forin') s.vars.forEach((v) => loopVarNames.add(v));
  });
  const readBefore = new Set();
  const firstAssign = new Map();
  const scan = (block, isTop) => {
    for (const s of block) {
      for (const e of stmtOwnExprs(s)) {
        for (const v of varsReadInExpr(e)) if (!firstAssign.has(v)) readBefore.add(v);
      }
      if (s.kind === 'assign') {
        for (const t of s.targets) {
          if (t.kind === 'var' && !firstAssign.has(t.name)) {
            firstAssign.set(t.name, isTop ? s : null);
          }
        }
      }
      for (const b of stmtNestedBlocks(s)) scan(b, false);
    }
  };
  scan(stmts, true);
  const remaining = [];
  for (const name of declaredVars) {
    const stmt = firstAssign.get(name);
    if (stmt && !readBefore.has(name) && !captured.has(name) && !loopVarNames.has(name)
      && stmt.targets.every((t) => t.kind === 'var'
        && firstAssign.get(t.name) === stmt && !readBefore.has(t.name)
        && !captured.has(t.name))) {
      stmt.localDecl = true;
      ctx.stats.localsConverted++;
    } else remaining.push(name);
  }
  return remaining;
}

/* ---------------- أسماء متغيرات الحلقات ---------------- */

function nameLoopVars(stmts, ctx) {
  const assigns = collectAssignments(stmts);
  const captured = capturedNames(stmts);
  const walk = (block, depth) => {
    for (const s of block) {
      if (s.kind === 'fornum' || s.kind === 'forin') {
        const vars = s.kind === 'fornum' ? [s.varName] : s.vars.slice();
        let wanted = null;
        if (s.kind === 'fornum') wanted = [['i', 'j', 'k', 'l'][Math.min(depth, 3)]];
        else {
          const call = s.exprs.length === 1 && s.exprs[0].kind === 'call' ? s.exprs[0] : null;
          const iterName = call && !call.method && call.func.kind === 'global' ? call.func.name
            : (s.exprs.length === 3 && s.exprs[0].kind === 'global' ? s.exprs[0].name : null);
          let element = 'value';
          const inner = call && call.args.length ? call.args[0] : null;
          if (inner && inner.kind === 'call' && inner.method) {
            element = { GetPlayers: 'player', GetChildren: 'child', GetDescendants: 'descendant' }[inner.method.name] || element;
          }
          if (iterName === 'pairs') wanted = ['key', element];
          else if (iterName === 'ipairs') wanted = ['index', element];
          else if (vars.length === 2) wanted = ['key', element];
          else if (vars.length === 1) wanted = [element];
        }
        if (wanted) {
          const bodyIdents = collectTreeIdents(s.body);
          const map = new Map();
          vars.forEach((v, idx) => {
            const name = wanted[idx];
            if (!name || !isVarN(v)) return;
            if (captured.has(v)) return;
            // لا استعمال خارج الحلقة: إسنادات السجل كلها داخل الجسم فقط
            const outsideAssign = (assigns.get(v) || []).some((a) => !s.body.includes(a.stmt)
              && !stmtNestedBlocks(s).some((b) => {
                let inside = false;
                eachStmtInBlock(b, (x) => { if (x === a.stmt) inside = true; });
                return inside;
              }));
            if (outsideAssign) return;
            // إسناد لمتغير الحلقة داخل الجسم أو حلقة داخلية بنفس الاسم: تخطَّ
            let assignedInBody = false;
            let nestedSameLoop = false;
            eachStmtInBlock(s.body, (x) => {
              if (x.kind === 'assign' && x.targets.some((t) => t.kind === 'var' && t.name === v)) assignedInBody = true;
              if ((x.kind === 'fornum' && x.varName === v)
                || (x.kind === 'forin' && x.vars.includes(v))) nestedSameLoop = true;
            });
            if (assignedInBody || nestedSameLoop) return;
            if (bodyIdents.has(name)) return;
            map.set(v, name);
          });
          if (map.size) {
            if (s.kind === 'fornum' && map.has(s.varName)) s.varName = map.get(s.varName);
            if (s.kind === 'forin') s.vars = s.vars.map((v) => map.get(v) || v);
            renameInBlock(s.body, map, { includeLoopVars: false, skipLoopShadow: true });
            ctx.stats.loopVarsNamed += map.size;
          }
        }
        walk(s.body, depth + 1);
        continue;
      }
      for (const b of stmtNestedBlocks(s)) walk(b, depth);
    }
  };
  walk(stmts, 0);
}

/* ---------------- أسماء دلالية بدليل ---------------- */

function evidenceNameFromExpr(expr, known) {
  if (!expr) return null;
  if (expr.kind === 'call') {
    const methodName = expr.method ? expr.method.name
      : (expr.func && expr.func.kind === 'index' && expr.func.key.kind === 'const'
        ? expr.func.key.value : null);
    const globalName = !expr.method && expr.func && expr.func.kind === 'global' ? expr.func.name : null;
    const firstArg = expr.args.find((a) => a.kind !== 'expand');
    if ((NAMED_ARG_METHODS.has(methodName) || globalName === 'GetService')
      && firstArg && firstArg.kind === 'const' && typeof firstArg.value === 'string'
      && isIdent(firstArg.value) && firstArg.value.length >= 2) {
      return firstArg.value;
    }
    if (methodName && KNOWN_RETURN_NAMES[methodName]) return KNOWN_RETURN_NAMES[methodName];
    if (methodName === 'Clone' && expr.method && expr.method.base.kind === 'var'
      && known.has(expr.method.base.name)) {
      return `${known.get(expr.method.base.name)}Clone`;
    }
    // Instance.new("Frame") -> Frame
    if (!expr.method && expr.func && expr.func.kind === 'index'
      && expr.func.base.kind === 'global' && expr.func.base.name === 'Instance'
      && expr.func.key.kind === 'const' && expr.func.key.value === 'new'
      && firstArg && firstArg.kind === 'const' && typeof firstArg.value === 'string'
      && isIdent(firstArg.value)) {
      return firstArg.value;
    }
    // require(".../ShadowProtection") -> ShadowProtection
    if (globalName === 'require' && firstArg && firstArg.kind === 'const'
      && typeof firstArg.value === 'string') {
      const base = firstArg.value.split(/[./\\]/).filter(Boolean).pop();
      if (base && isIdent(base) && /^[A-Z]/.test(base)) return base;
    }
    if (globalName) {
      const byGlobal = { tostring: 'text', tonumber: 'number', type: 'valueType', typeof: 'valueType' };
      if (byGlobal[globalName]) return byGlobal[globalName];
      if (globalName === 'select' && firstArg && firstArg.kind === 'const'
        && firstArg.value === '#') return 'argCount';
    }
    if (!expr.method && expr.func && expr.func.kind === 'index'
      && expr.func.base.kind === 'global'
      && expr.func.key.kind === 'const' && typeof expr.func.key.value === 'string') {
      const lib = expr.func.base.name;
      const fn = expr.func.key.value;
      if (lib === 'string' && ['format', 'upper', 'lower', 'sub', 'rep', 'reverse', 'gsub', 'char'].includes(fn)) return 'text';
      if (lib === 'string' && fn === 'byte') return 'byteValue';
      if (lib === 'table' && fn === 'concat') return 'text';
      if (lib === 'math' && ['floor', 'ceil', 'round'].includes(fn)) return 'rounded';
    }
    return null;
  }
  if (expr.kind === 'index' && expr.key.kind === 'const'
    && typeof expr.key.value === 'string' && isIdent(expr.key.value)
    && expr.key.value.length >= 2 && !PROPERTY_NAME_STOPLIST.has(expr.key.value)
    && !expr.key.value.startsWith('_')) {
    return expr.key.value;
  }
  if (expr.kind === 'global') {
    return { game: 'Game', workspace: 'Workspace', script: 'Script' }[expr.name] || null;
  }
  if (expr.kind === 'var' && known.has(expr.name)) return known.get(expr.name);
  if (expr.kind === 'closure' && expr.child.fields && expr.child.fields.name
    && isIdent(expr.child.fields.name) && expr.child.fields.name.length >= 2
    && !PROTO_NAME_STOPLIST.has(expr.child.fields.name)) {
    return expr.child.fields.name;
  }
  // أسماء اصطلاحية من شكل العملية نفسه (مستنتجة، لا أصلية مدّعاة):
  // #x -> count، tostring -> text، type -> valueType، جدول موضعي -> items
  if (expr.kind === 'un' && expr.op === '#') {
    const inner = expr.arg;
    if (inner && inner.kind === 'call') {
      const m = inner.method ? inner.method.name
        : (inner.func && inner.func.kind === 'index' && inner.func.key.kind === 'const'
          ? inner.func.key.value : null);
      const byMethod = {
        GetPlayers: 'playerCount', GetChildren: 'childCount',
        GetDescendants: 'descendantCount', GetTagged: 'taggedCount',
      };
      if (m && byMethod[m]) return byMethod[m];
    }
    if (inner && inner.kind === 'var' && known.has(inner.name)) {
      const base = known.get(inner.name);
      return `${base.charAt(0).toLowerCase()}${base.slice(1)}Count`;
    }
    return 'count';
  }
  if (expr.kind === 'table' && expr.entries.length > 0) {
    const positional = expr.entries.filter((en) => en.index != null || en.expand).length;
    if (positional >= 2 && positional >= expr.entries.length - positional) return 'items';
    if (positional === expr.entries.length) return 'items';
  }
  if (expr.kind === 'bin' && expr.op === '..') {
    let hasString = false;
    walkExpr(expr, (x) => {
      if (x.kind === 'const' && typeof x.value === 'string') hasString = true;
    });
    if (hasString) return 'text';
  }
  return null;
}

function storeEvidence(stmts, assigns) {
  const byVar = new Map();
  const add = (name, candidate) => {
    if (!isVarN(name) || !candidate || !isIdent(candidate) || candidate.length < 2) return;
    if (!byVar.has(name)) byVar.set(name, new Set());
    byVar.get(name).add(candidate);
  };
  const isClosureVar = (name) => (assigns.get(name) || [])
    .some((a) => a.value && a.value.kind === 'closure');
  eachStmtInBlock(stmts, (s) => {
    if (s.kind === 'assign' && s.targets.length === 1 && s.targets[0].kind === 'index'
      && s.targets[0].key.kind === 'const' && typeof s.targets[0].key.value === 'string'
      && s.values.length === 1 && s.values[0].kind === 'var') {
      add(s.values[0].name, s.targets[0].key.value);
    }
    for (const e of stmtOwnExprs(s)) {
      walkExpr(e, (x) => {
        if (x.kind === 'table') {
          x.entries.forEach((en) => {
            if (en.key && en.key.kind === 'const' && typeof en.key.value === 'string'
              && en.value && en.value.kind === 'var') add(en.value.name, en.key.value);
          });
        }
        if (x.kind === 'call') {
          const callee = x.method ? x.method.name
            : (x.func && x.func.kind === 'global' ? x.func.name
              : (x.func && x.func.kind === 'index' && x.func.key.kind === 'const'
                ? x.func.key.value : null));
          if (['print', 'warn', 'error', 'assert', 'tostring', 'type', 'typeof'].includes(callee)) return;
          // table.sort(t, cmp) -> compare ؛ Event:Connect(fn) -> on<Event>
          if (callee === 'sort' && x.args.length >= 2 && x.args[1].kind === 'var'
            && isClosureVar(x.args[1].name)) {
            add(x.args[1].name, 'compare');
          }
          if (x.method && x.method.name === 'Connect' && x.args.length >= 1
            && x.args[0].kind === 'var' && isClosureVar(x.args[0].name)) {
            let eventName = null;
            const base = x.method.base;
            if (base.kind === 'index' && base.key.kind === 'const'
              && typeof base.key.value === 'string') eventName = base.key.value;
            else if (base.kind === 'var') {
              const baseAssigns = assigns.get(base.name) || [];
              if (baseAssigns.length === 1 && baseAssigns[0].value
                && baseAssigns[0].value.kind === 'index'
                && baseAssigns[0].value.key.kind === 'const'
                && typeof baseAssigns[0].value.key.value === 'string') {
                eventName = baseAssigns[0].value.key.value;
              }
            }
            if (eventName && isIdent(eventName)) add(x.args[0].name, `on${eventName}`);
          }
          x.args.forEach((arg, i) => {
            const neighbour = x.args[i + 1] || x.args[i - 1];
            if (arg.kind === 'const' && typeof arg.value === 'string' && isIdent(arg.value)
              && arg.value.length >= 3 && neighbour && neighbour.kind === 'var'
              && isClosureVar(neighbour.name)) {
              add(neighbour.name, arg.value);
            }
          });
        }
      });
    }
  });
  return byVar;
}

function semanticNaming(stmts, ctx) {
  const assigns = collectAssignments(stmts);
  const store = storeEvidence(stmts, assigns);
  const loopVarNames = new Set();
  const nestedLocalDecls = new Set();
  eachStmtInBlock(stmts, (s, block, index, depth) => {
    if (s.kind === 'fornum') loopVarNames.add(s.varName);
    if (s.kind === 'forin') s.vars.forEach((v) => loopVarNames.add(v));
    if (depth > 0 && s.kind === 'assign' && s.localDecl) {
      s.targets.forEach((t) => { if (t.kind === 'var') nestedLocalDecls.add(t.name); });
    }
  });

  // مرشحون من شكل الاستعمال: مجمّع (init + إسناد ذاتي) ونتائج pcall
  const shapeCandidates = new Map();
  {
    const insertedInto = new Set();
    eachStmtInBlock(stmts, (s) => {
      for (const e of stmtOwnExprs(s)) {
        walkExpr(e, (x) => {
          if (x.kind === 'call' && !x.method && x.func && x.func.kind === 'index'
            && x.func.base.kind === 'global' && x.func.base.name === 'table'
            && x.func.key.kind === 'const' && x.func.key.value === 'insert'
            && x.args.length && x.args[0].kind === 'var') {
            insertedInto.add(x.args[0].name);
          }
        });
      }
      if (s.kind === 'assign') {
        for (const t of s.targets) {
          if (t.kind === 'index' && t.base.kind === 'var') insertedInto.add(t.base.name);
        }
      }
    });
    for (const [name, list] of assigns) {
      if (!isVarN(name)) continue;
      const singles = list.filter((a) => !a.multi && a.value);
      if (singles.length !== list.length || !singles.length) continue;
      const init = singles.find((a) => a.value.kind === 'const'
        && (a.value.value === 0 || a.value.value === ''));
      const emptyTable = singles.length === 1 && singles[0].value.kind === 'table'
        && singles[0].value.entries.length === 0 && insertedInto.has(name);
      if (emptyTable) { shapeCandidates.set(name, 'items'); continue; }
      if (!init) continue;
      const rest = singles.filter((a) => a !== init
        && !(a.value.kind === 'const' && a.value.value === null));
      if (!rest.length) continue;
      const selfBin = (a, op) => a.value.kind === 'bin' && a.value.op === op
        && a.value.left.kind === 'var' && a.value.left.name === name;
      if (init.value.value === 0 && rest.every((a) => selfBin(a, '+'))) {
        const byOne = rest.every((a) => a.value.right.kind === 'const' && a.value.right.value === 1);
        shapeCandidates.set(name, byOne ? 'count' : 'total');
      } else if (init.value.value === '' && rest.every((a) => selfBin(a, '..'))) {
        shapeCandidates.set(name, 'text');
      }
    }
    // local success, result = pcall/xpcall(...)
    eachStmtInBlock(stmts, (s) => {
      if (s.kind !== 'assign' || s.targets.length < 2 || s.values.length !== 1) return;
      const v = s.values[0];
      if (!v || v.kind !== 'call' || v.method || !v.func || v.func.kind !== 'global') return;
      if (v.func.name !== 'pcall' && v.func.name !== 'xpcall') return;
      const names = ['success', 'result'];
      s.targets.slice(0, 2).forEach((t, i) => {
        if (t.kind !== 'var' || !isVarN(t.name) || shapeCandidates.has(t.name)) return;
        // لا إعادة استعمال للسجل لقيمة أخرى غير نتيجة pcall/CLEAR
        const all = assigns.get(t.name) || [];
        const clean = all.every((a) => a.multi
          || (a.value && a.value.kind === 'const' && a.value.value === null));
        if (clean) shapeCandidates.set(t.name, names[i]);
      });
    });
  }

  // جولات: نسخ/Clone من متغير سُمّي في جولة سابقة
  const known = new Map();
  for (let round = 0; round < 6; round++) {
    let progressed = false;
    for (const [name, list] of assigns) {
      if (!isVarN(name) || known.has(name)) continue;
      if (loopVarNames.has(name) || nestedLocalDecls.has(name)) continue;
      if (ctx.paramNames.includes(name) || ctx.upNames.includes(name)) continue;
      const candidates = new Set();
      let blocked = false;
      for (const a of list) {
        if (a.multi || !a.value) { blocked = true; break; }
        const v = a.value;
        if (v.kind === 'const' && v.value === null) continue; // CLEAR
        if (varUsesInExpr(v, name) > 0) continue; // تطور ذاتي: var = var + 1
        const candidate = evidenceNameFromExpr(v, known);
        if (!candidate) {
          // closure/جدول بلا دليل داخلي: دليل مفتاح التخزين قد يسمّيه
          if (v.kind === 'closure' || v.kind === 'table') continue;
          blocked = true; break;
        }
        candidates.add(candidate);
      }
      if (candidates.size > 1) continue;
      let candidate = candidates.size === 1 ? [...candidates][0] : null;
      if (!candidate && shapeCandidates.has(name)) candidate = shapeCandidates.get(name);
      if (blocked && !shapeCandidates.has(name)) continue;
      if (!candidate) {
        const stored = store.get(name);
        if (stored && stored.size === 1) candidate = [...stored][0];
      }
      if (candidate && candidate !== name) {
        known.set(name, candidate);
        progressed = true;
      }
    }
    if (!progressed) break;
  }
  if (!known.size) return new Map();

  // حل التصادمات: معرّفات الـproto والـglobals وأجسام closures الملتقطة
  const ownIdents = collectTreeIdents(stmts);
  const globals = new Set();
  eachStmtInBlock(stmts, (s) => {
    for (const e of stmtOwnExprs(s)) {
      walkExpr(e, (x) => { if (x.kind === 'global') globals.add(x.name); });
    }
  });
  const capturingSubtreeIdents = new Map();
  eachStmtInBlock(stmts, (s) => {
    for (const e of stmtOwnExprs(s)) {
      walkExpr(e, (x) => {
        if (x.kind !== 'closure') return;
        for (const up of x.child.upNames) {
          if (!known.has(up)) continue;
          if (!capturingSubtreeIdents.has(up)) capturingSubtreeIdents.set(up, new Set());
          collectTreeIdents(x.child.stmts, capturingSubtreeIdents.get(up));
          x.child.paramNames.forEach((p) => capturingSubtreeIdents.get(up).add(p));
        }
      });
    }
  });
  // ترتيب أول إسناد لثبات اللواحق
  const firstSeen = [];
  eachStmtInBlock(stmts, (s) => {
    if (s.kind === 'assign') {
      s.targets.forEach((t) => {
        if (t.kind === 'var' && known.has(t.name) && !firstSeen.includes(t.name)) firstSeen.push(t.name);
      });
    }
  });
  const taken = new Set([...ctx.paramNames, ...ctx.upNames, ...globals]);
  for (const ident of ownIdents) if (!known.has(ident)) taken.add(ident);
  const rename = new Map();
  for (const name of firstSeen) {
    const base = known.get(name);
    const subtree = capturingSubtreeIdents.get(name) || new Set();
    let candidate = base;
    let suffix = 2;
    while (taken.has(candidate) || (subtree.has(candidate) && candidate !== name)) {
      candidate = `${base}_${suffix++}`;
    }
    taken.add(candidate);
    rename.set(name, candidate);
  }
  renameInBlock(stmts, rename, { includeLoopVars: false, skipLoopShadow: true });
  ctx.stats.semanticNames += rename.size;
  return rename;
}

/* إعادة ترقيم var_N الباقية باتساق (var_1, var_2, ... بأول ظهور) */
function renumberVars(stmts, ctx) {
  const order = [];
  const note = (name) => {
    if (isVarN(name) && !order.includes(name)
      && !ctx.upNames.includes(name) && !ctx.paramNames.includes(name)) order.push(name);
  };
  ctx.declaredVars.forEach(note);
  eachStmtInBlock(stmts, (s) => {
    if (s.kind === 'fornum') note(s.varName);
    if (s.kind === 'forin') s.vars.forEach(note);
    if (s.kind === 'assign') s.targets.forEach((t) => { if (t.kind === 'var') note(t.name); });
    for (const e of stmtOwnExprs(s)) {
      walkExpr(e, (x) => { if (x.kind === 'var') note(x.name); });
    }
  });
  if (!order.length) return new Map();
  // أرقام محجوزة: معرّفات أجسام closures تلتقط أحد هذه الأسماء
  const reserved = new Set([...ctx.upNames, ...ctx.paramNames].filter(isVarN));
  eachStmtInBlock(stmts, (s) => {
    for (const e of stmtOwnExprs(s)) {
      walkExpr(e, (x) => {
        if (x.kind !== 'closure') return;
        if (!x.child.upNames.some((u) => order.includes(u))) return;
        for (const ident of collectTreeIdents(x.child.stmts)) {
          if (isVarN(ident) && !x.child.upNames.includes(ident)) reserved.add(ident);
        }
      });
    }
  });
  const rename = new Map();
  let next = 1;
  for (const name of order) {
    let candidate = `var_${next}`;
    while (reserved.has(candidate)) { next++; candidate = `var_${next}`; }
    next++;
    if (candidate !== name) rename.set(name, candidate);
  }
  if (rename.size) {
    renameInBlock(stmts, rename, { includeLoopVars: true });
    ctx.stats.renumbered += rename.size;
  }
  return rename;
}

/* local function Name() / function t.Name() بدل إسناد closure */
function functionDefConversion(stmts, ctx) {
  eachStmtInBlock(stmts, (s) => {
    if (s.kind !== 'assign' || s.targets.length !== 1 || s.values.length !== 1) return;
    if (!s.values[0] || s.values[0].kind !== 'closure') return;
    const t = s.targets[0];
    const ok = (t.kind === 'var' && s.localDecl)
      || (t.kind === 'global' && isIdent(t.name))
      || (t.kind === 'index' && t.key.kind === 'const'
        && typeof t.key.value === 'string' && isIdent(t.key.value) && isPureBase(t.base));
    if (ok && !s.funcDef) {
      s.funcDef = true;
      ctx.stats.functionDefs++;
    }
  });
}

/*
 * أسماء معاملات بدليل بنيوي فقط: مقارن table.sort (return arg1 < arg2)
 * -> a, b، وclosures مخزنة تحت __index/__newindex/__call -> self/key/value.
 * أي تعارض مع معرّف موجود في جسم الـclosure يلغي إعادة التسمية (fail-closed).
 */
function renameClosureParams(child, wanted, ctx) {
  if (!child || !Array.isArray(child.paramNames) || !child.paramNames.length) return;
  const idents = collectTreeIdents(child.stmts);
  const map = new Map();
  child.paramNames.forEach((param, i) => {
    const name = wanted[i];
    if (!name || !/^arg_\d+$/.test(param)) return;
    if (idents.has(name) || child.upNames.includes(name)) return;
    if ([...map.values()].includes(name)) return;
    map.set(param, name);
  });
  if (!map.size) return;
  child.paramNames = child.paramNames.map((param) => map.get(param) || param);
  renameInBlock(child.stmts, map, { includeLoopVars: true });
  ctx.stats.paramNames += map.size;
}

function nameParams(stmts, ctx) {
  // مقارن: جسم وحيد return arg_1 < arg_2 (أو <=, >, >=)
  const params = ctx.paramNames || [];
  if (params.length === 2 && stmts.length === 1 && stmts[0].kind === 'return'
    && stmts[0].values.length === 1) {
    const v = stmts[0].values[0];
    if (v.kind === 'bin' && ['<', '<=', '>', '>='].includes(v.op)
      && v.left.kind === 'var' && v.right.kind === 'var'
      && v.left.name === params[0] && v.right.name === params[1]) {
      const map = new Map([[params[0], 'a'], [params[1], 'b']]);
      renameInBlock(stmts, map, { includeLoopVars: true });
      ctx.paramNames = ['a', 'b'];
      ctx.stats.paramNames += 2;
    }
  }
  // metamethods مخزنة في جدول
  const metaParams = {
    __index: ['self', 'key'],
    __newindex: ['self', 'key', 'value'],
    __call: ['self'],
    __tostring: ['self'],
    __len: ['self'],
  };
  eachStmtInBlock(stmts, (s) => {
    for (const e of stmtOwnExprs(s)) {
      walkExpr(e, (x) => {
        if (x.kind !== 'table') return;
        for (const en of x.entries) {
          if (en.key && en.key.kind === 'const' && typeof en.key.value === 'string'
            && metaParams[en.key.value] && en.value && en.value.kind === 'closure') {
            renameClosureParams(en.value.child, metaParams[en.key.value], ctx);
          }
        }
      });
    }
    if (s.kind === 'assign' && s.targets.length === 1 && s.targets[0].kind === 'index'
      && s.targets[0].key.kind === 'const' && typeof s.targets[0].key.value === 'string'
      && metaParams[s.targets[0].key.value]
      && s.values.length === 1 && s.values[0].kind === 'closure') {
      renameClosureParams(s.values[0].child, metaParams[s.targets[0].key.value], ctx);
    }
  });
}

function beautifyProto(stmts, ctx) {
  let list = stmts;
  removeSelfAssigns(list, ctx);
  foldPackTakes(list, ctx);
  foldPackReads(list, ctx);
  methodSugar(list, ctx.stats);
  eliminateAliasesAndDead(list, ctx);
  foldStoredClosures(list, ctx);
  list = structureGuards(list, ctx, true);
  methodSugar(list, ctx.stats);
  eliminateAliasesAndDead(list, ctx);
  foldStoredClosures(list, ctx);
  ctx.declaredVars = convertFirstAssignsToLocal(list, ctx.declaredVars, ctx);
  nameLoopVars(list, ctx);
  const semantic = semanticNaming(list, ctx);
  ctx.declaredVars = ctx.declaredVars.map((d) => semantic.get(d) || d);
  nameParams(list, ctx);
  const renumbered = renumberVars(list, { ...ctx, declaredVars: ctx.declaredVars });
  ctx.declaredVars = ctx.declaredVars.map((d) => renumbered.get(d) || d);
  functionDefConversion(list, ctx);
  // إعلان رأس بلا أي ظهور لاحق يُحذف
  const used = namesUsedIn(list);
  const captured = capturedNames(list);
  ctx.declaredVars = ctx.declaredVars.filter((d) => used.has(d) || captured.has(d));
  return { stmts: list, declaredVars: ctx.declaredVars, paramNames: ctx.paramNames };
}

/* ------------------------------------------------------------------ */
/* رفع proto واحد                                                      */
/* ------------------------------------------------------------------ */

class Unstructured extends Error {}

const BIN_OPS = {
  ADD: '+', SUB: '-', MUL: '*', DIV: '/', IDIV: '//', MOD: '%', POW: '^',
  CONCAT: '..', LT: '<', LE: '<=', GT: '>', GE: '>=', EQ: '==', NE: '~=',
};
const UN_OPS = { NOT: 'not', NEG: '-', LEN: '#' };

function liftProto(raw, env, g) {
  // env: {isRoot, path, upNames:[], reservedNames:Set}
  const protoId = ++g.nextProtoId;
  // أدلة captures من الأبناء (سجلات cell في هذا الـproto) تُحسب بعد تحديد الحقول
  const fields = identifyProtoFields(raw, g.fieldKeys, {
    map: g.map, argSlots: g.argSlots, ambiguousIds: g.ambiguousIds,
    isRoot: env.isRoot, childNeedsUpvalues: env.childNeedsUpvalues || 0,
  });
  for (const msg of fields.ambiguous) {
    if (fields._metadataAmbiguous && /max_register\/line/.test(msg)) {
      g.warn(`${env.path}: ${msg} (metadata only)`);
    } else {
      g.warn(`${env.path}: ${msg}`);
      g.partial = true;
    }
  }
  if (fields.name) g.protoNames.push({ path: env.path, name: fields.name });

  const instructions = fields._decoded || [];
  const constants = fields.constants || [];
  const children = fields.children || [];
  const captures = fields.captures || [];
  const params = fields.params || [];

  const paramRegToName = new Map();
  let paramNames = params.map((p, i) => {
    paramRegToName.set(Math.abs(p), `arg_${i + 1}`);
    return `arg_${i + 1}`;
  });
  const upCount = Math.max(captures.length, fields._maxUpIdx || 0);
  const upNames = [];
  for (let i = 0; i < upCount; i++) upNames.push(env.upNames[i] || `up_${i + 1}`);
  if (!env.isRoot && upCount > env.upNames.length && captures.length === 0 && upCount > 0) {
    g.warn(`${env.path}: upvalues referenced but captures unknown; using up_N placeholders`);
    g.partial = true;
  }

  // سجلات cell: params ملتقطة، أهداف CELL، معاملات GETCELL/SETCELL،
  // captures موجبة في الأبناء، وجهات ITERNEXT السالبة
  const cellRegs = new Set();
  params.forEach((p) => { if (p < 0) cellRegs.add(Math.abs(p)); });
  for (const ins of instructions) {
    if (ins.op === 'CELL' && isInt(ins.a)) cellRegs.add(ins.a);
    if (ins.op === 'GETCELL' && isInt(ins.b)) cellRegs.add(ins.b);
    if (ins.op === 'SETCELL' && isInt(ins.a)) cellRegs.add(ins.a);
    if (ins.op === 'ITERNEXT' && Array.isArray(ins.d)) {
      if (isInt(ins.d[1]) && ins.d[1] < 0) cellRegs.add(-ins.d[1]);
      if (isInt(ins.d[2]) && ins.d[2] < 0) cellRegs.add(-ins.d[2]);
    }
  }
  const childFieldsCache = children.map((child, i) => {
    // captures الأبناء تحدد سجلات cell هنا؛ childNeedsUpvalues من أحفادهم لاحقًا
    const cf = identifyProtoFields(child, g.fieldKeys, {
      map: g.map, argSlots: g.argSlots, ambiguousIds: g.ambiguousIds,
      isRoot: false, childNeedsUpvalues: 0,
    });
    void i;
    return cf;
  });
  for (const cf of childFieldsCache) {
    for (const cap of cf.captures || []) if (cap > 0) cellRegs.add(cap);
  }

  const reserved = new Set([...upNames, ...(env.reservedNames || [])]);
  const regNameOverride = new Map();
  const varName = (reg) => {
    if (paramRegToName.has(reg)) return paramRegToName.get(reg);
    if (regNameOverride.has(reg)) return regNameOverride.get(reg);
    const base = `var_${reg}`;
    return reserved.has(base) ? `var_${reg}_p${protoId}` : base;
  };
  const cellVarNames = new Set([...cellRegs].map((r) => varName(r)));
  const nonInlinable = new Set([...cellVarNames, ...upNames, ...paramNames]);

  const jumpTargets = new Set();
  for (const ins of instructions) {
    const t = jumpTargetOf(ins);
    if (t != null) jumpTargets.add(t);
    if (ins.op === 'ITERNEXT' && Array.isArray(ins.d)) {
      if (ins.d[0]) jumpTargets.add(ins.d[0]);
      if (ins.d[3]) jumpTargets.add(ins.d[3]);
    }
  }

  let packCounter = 0;
  let blockCounter = 0;
  // معلومات مؤقتة لكل سجل: حزمة/جدول قيد البناء/ثابت/فهرس/طريقة
  const regInfo = new Map();
  const clearInfo = (reg) => regInfo.delete(reg);
  const clearAllInfo = () => regInfo.clear();

  function unresolved(ins, reason) {
    const key = `${env.path}:${ins.pc}:${ins.id}`;
    if (!g.unresolvedKeys.has(key)) {
      g.unresolvedKeys.add(key);
      g.unresolved.push({ proto: env.path, pc: ins.pc, id: ins.id, op: ins.op, reason });
    }
    g.partial = true;
    g.markers++;
    return {
      kind: 'raw',
      text: `error("Prometheus-Rust lifter: unresolved instruction at pc ${ins.pc} (opcode id ${ins.id}${reason ? `: ${reason}` : ''})")`,
    };
  }

  function constAt(idx, ins) {
    if (!isInt(idx) || idx < 1 || idx > constants.length) {
      return { ok: false, stmt: unresolved(ins, `constant index ${idx} out of range`) };
    }
    return { ok: true, value: constants[idx - 1] };
  }

  function readReg(reg, opts = {}) {
    if (reg === 0) return E.nil();
    const info = regInfo.get(reg);
    if (info && !opts.keepInfo) {
      // قراءة كقيمة تُنهي بناء الجدول/الحزمة المعلّق
      if (info.table || info.pack) clearInfo(reg);
    }
    return E.var(varName(reg), reg);
  }

  function assignReg(stmts, reg, expr, info) {
    const stmt = { kind: 'assign', targets: [E.var(varName(reg), reg)], values: [expr] };
    stmts.push(stmt);
    clearInfo(reg);
    if (info) regInfo.set(reg, info);
    return stmt;
  }

  // حزمة سجل: استهلاك الإسناد المعلّق إن كان آمنًا، وإلا unpack من متغير
  function packOfReg(reg, stmts, blockId) {
    if (reg === 0) return E.pack([], null);
    const info = regInfo.get(reg);
    if (info && info.pack && info.blockId === blockId && stmts.includes(info.stmt)) {
      // لا كتابات لمتغيرات عناصر الحزمة ولا حواجز منذ إنشاء الحزمة
      const packVars = new Set();
      info.pack.items.forEach((i) => varsReadInExpr(i, packVars));
      const idx = stmts.indexOf(info.stmt);
      let safe = true;
      for (let i = idx + 1; i < stmts.length; i++) {
        if (stmtIsBarrier(stmts[i])) safe = false;
        for (const v of packVars) if (stmtAssignsVar(stmts[i], v)) safe = false;
      }
      if (safe) {
        stmts.splice(idx, 1);
        clearInfo(reg);
        return info.pack;
      }
    }
    clearInfo(reg);
    return E.pack([], E.unpackPack(E.var(varName(reg), reg)));
  }

  function makeCallExpr(funcReg, argExprs, firstArgReg) {
    const info = regInfo.get(funcReg);
    if (info && info.indexBaseReg != null && typeof info.indexKeyConst === 'string'
      && isIdent(info.indexKeyConst) && firstArgReg === info.indexBaseReg) {
      return E.call(null, argExprs.slice(1), {
        method: { base: E.var(varName(info.indexBaseReg), info.indexBaseReg), name: info.indexKeyConst },
      });
    }
    return E.call(readReg(funcReg), argExprs);
  }

  function emitCall(stmts, blockId, ins, destReg, funcReg, argExprs, firstArgReg, mode) {
    const callExpr = makeCallExpr(funcReg, argExprs, firstArgReg);
    if (mode === 0) {
      stmts.push({ kind: 'expr', value: callExpr });
      clearInfo(destReg);
    } else if (mode === 1) {
      if (!isInt(destReg) || destReg <= 0) { stmts.push(unresolved(ins, 'call result register invalid')); return; }
      assignReg(stmts, destReg, callExpr);
    } else if (mode === -1) {
      if (!isInt(destReg) || destReg <= 0) { stmts.push(unresolved(ins, 'call pack register invalid')); return; }
      const pack = E.pack([], callExpr);
      const stmt = assignReg(stmts, destReg, pack);
      regInfo.set(destReg, { pack, stmt, blockId });
    } else if (mode === 2) {
      if (!isInt(destReg) || destReg <= 0) { stmts.push(unresolved(ins, 'call result register invalid')); return; }
      stmts.push({
        kind: 'assign',
        targets: [E.var(varName(destReg), destReg), E.var(varName(destReg + 1), destReg + 1)],
        values: [callExpr],
      });
      clearInfo(destReg); clearInfo(destReg + 1);
    } else {
      stmts.push(unresolved(ins, `unknown call result mode ${mode}`));
    }
  }

  function nilAssign(stmts, reg) {
    if (!isInt(reg) || reg <= 0) return;
    if (cellRegs.has(reg)) { clearInfo(reg); return; } // تحرير مرجع cell، لا مسح قيمة ملتقطة
    assignReg(stmts, reg, E.nil());
  }

  /* ترجمة تعليمة مستقيمة (غير قفز) إلى جمل */
  function translateStraight(ins, stmts, blockId, nextIns) {
    const { op, a, b, c, d } = ins;
    const bad = (reason) => { stmts.push(unresolved(ins, reason)); };
    const needReg = (v) => isInt(v) && v >= 0;

    if (!op) { bad('unknown opcode id'); return; }
    if (ins.ambiguousNilClear) g.ambiguousNilClear++;

    switch (op) {
      case 'LOAD': {
        const k = constAt(b, ins);
        if (!k.ok) { stmts.push(k.stmt); assignReg(stmts, a, E.nil()); break; }
        assignReg(stmts, a, E.const(k.value), { constValue: k.value });
        break;
      }
      case 'NIL': case 'CLEAR': case 'NILCLEAR':
        nilAssign(stmts, a);
        break;
      case 'CLEARS': {
        if (!Array.isArray(a)) { bad('CLEARS operand is not a register list'); break; }
        a.forEach((reg) => nilAssign(stmts, reg));
        break;
      }
      case 'MOVE': {
        if (!needReg(a) || !needReg(b)) { bad('MOVE operands invalid'); break; }
        if (cellRegs.has(b) && !paramRegToName.has(a)) {
          // نسخ مرجع cell: الاسم نفسه
          regNameOverride.set(a, varName(b));
          cellRegs.add(a);
          cellVarNames.add(varName(a));
          nonInlinable.add(varName(a));
          clearInfo(a);
          break;
        }
        const info = regInfo.get(b);
        assignReg(stmts, a, readReg(b), info && info.constValue !== undefined ? { constValue: info.constValue } : undefined);
        break;
      }
      case 'CELL': {
        if (!needReg(a)) { bad('CELL operands invalid'); break; }
        cellRegs.add(a);
        regNameOverride.delete(a);
        cellVarNames.add(varName(a));
        nonInlinable.add(varName(a));
        const cellStmt = assignReg(stmts, a, b === 0 || b === undefined ? E.nil() : readReg(b));
        cellStmt.cellDecl = true;
        break;
      }
      case 'GETCELL':
        cellRegs.add(b);
        assignReg(stmts, a, E.var(varName(b), b));
        break;
      case 'SETCELL':
        cellRegs.add(a);
        stmts.push({ kind: 'assign', targets: [E.var(varName(a), a)], values: [readReg(b)] });
        clearInfo(a);
        break;
      case 'GETUP': {
        if (!isInt(b) || b < 1 || b > upNames.length) { bad(`upvalue index ${b} out of range`); assignReg(stmts, a, E.nil()); break; }
        assignReg(stmts, a, E.var(upNames[b - 1]));
        break;
      }
      case 'SETUP': {
        if (!isInt(a) || a < 1 || a > upNames.length) { bad(`upvalue index ${a} out of range`); break; }
        stmts.push({ kind: 'assign', targets: [E.var(upNames[a - 1])], values: [readReg(b)] });
        break;
      }
      case 'GLOBAL': case 'GLOBALV': {
        const k = constAt(b, ins);
        if (!k.ok || typeof k.value !== 'string') { stmts.push(k.ok ? unresolved(ins, 'global name constant is not a string') : k.stmt); assignReg(stmts, a, E.nil()); break; }
        assignReg(stmts, a, E.global(k.value), { globalName: k.value });
        break;
      }
      case 'SETGLOBAL': {
        const k = constAt(a, ins);
        if (!k.ok || typeof k.value !== 'string') { stmts.push(k.ok ? unresolved(ins, 'global name constant is not a string') : k.stmt); break; }
        stmts.push({ kind: 'assign', targets: [E.global(k.value)], values: [readReg(b)] });
        break;
      }
      case 'GETSORT':
        assignReg(stmts, a, E.index(E.global('table'), E.const('sort')),
          { indexBaseReg: null, indexKeyConst: 'sort' });
        break;
      case 'GETTABLE': {
        const keyInfo = regInfo.get(c);
        const expr = E.index(readReg(b), readReg(c));
        assignReg(stmts, a, expr, {
          indexBaseReg: b,
          indexKeyConst: keyInfo && typeof keyInfo.constValue === 'string' ? keyInfo.constValue : undefined,
        });
        break;
      }
      case 'SETTABLE': {
        const keyInfo = regInfo.get(b);
        const keyConst = keyInfo && keyInfo.constValue !== undefined ? keyInfo.constValue : undefined;
        const valueExpr = readReg(c);
        const info = regInfo.get(a);
        if (info && info.table && info.blockId === blockId && stmts.includes(info.stmt)
          && keyConst !== undefined && canMergeTableEntry(info, stmts)) {
          const dup = info.entries.some((en) => en.key && en.key.kind === 'const' && en.key.value === keyConst);
          if (!dup) {
            info.entries.push({ index: null, key: E.const(keyConst), value: valueExpr });
            moveStmtToEnd(stmts, info.stmt);
            break;
          }
        }
        const keyExpr = keyConst !== undefined ? E.const(keyConst) : readReg(b);
        stmts.push({ kind: 'assign', targets: [E.index(E.var(varName(a), a), keyExpr)], values: [valueExpr] });
        if (info && info.table) clearInfo(a);
        break;
      }
      case 'TABLE': {
        const entries = [];
        const stmt = assignReg(stmts, a, E.table(entries));
        regInfo.set(a, { table: true, entries, stmt, blockId });
        break;
      }
      case 'EXPAND': {
        if (!needReg(a) || !isInt(b)) { bad('EXPAND operands invalid'); break; }
        const info = regInfo.get(a);
        const canMerge = info && info.table && info.blockId === blockId && stmts.includes(info.stmt)
          && canMergeTableEntry(info, stmts);
        if (Array.isArray(c)) {
          const values = c.map((reg) => readReg(reg));
          if (canMerge) {
            values.forEach((v, i) => info.entries.push({ index: b + i, key: null, value: v }));
            moveStmtToEnd(stmts, info.stmt);
          } else {
            values.forEach((v, i) => {
              stmts.push({ kind: 'assign', targets: [E.index(E.var(varName(a), a), E.const(b + i))], values: [v] });
            });
            if (info && info.table) clearInfo(a);
          }
        } else if (isInt(c)) {
          const pack = packOfReg(c, stmts, blockId);
          if (canMerge && pack.tail && b === nextPositionalIndex(info.entries)) {
            pack.items.forEach((v, i) => info.entries.push({ index: b + i, key: null, value: v }));
            info.entries.push({ expand: E.pack([], pack.tail) });
            moveStmtToEnd(stmts, info.stmt);
          } else if (canMerge && !pack.tail) {
            pack.items.forEach((v, i) => info.entries.push({ index: b + i, key: null, value: v }));
            moveStmtToEnd(stmts, info.stmt);
          } else {
            if (info && info.table) clearInfo(a);
            emitExpandLoop(stmts, a, b, pack);
          }
        } else bad('EXPAND operand invalid');
        break;
      }
      case 'ARGS': {
        if (!Array.isArray(b)) { bad('ARGS operand is not a register list'); break; }
        const items = b.map((reg) => readReg(reg));
        let tail = null;
        if (isInt(c) && c !== 0) {
          const tailPack = packOfReg(c, stmts, blockId);
          items.push(...tailPack.items);
          tail = tailPack.tail;
        }
        const pack = E.pack(items, tail);
        const stmt = assignReg(stmts, a, pack);
        regInfo.set(a, { pack, stmt, blockId });
        break;
      }
      case 'TAKE': {
        if (!isInt(c)) { bad('TAKE index invalid'); break; }
        const info = regInfo.get(b);
        if (info && info.pack && info.blockId === blockId && stmts.includes(info.stmt)) {
          const pack = info.pack;
          if (c >= 1 && c <= pack.items.length) {
            assignReg(stmts, a, cloneExpr(pack.items[c - 1]));
            break;
          }
          if (pack.tail && pack.tail.kind === 'vararg') {
            const sel = c - pack.items.length;
            assignReg(stmts, a, sel === 1
              ? E.call(E.global('select'), [E.const(1), E.vararg()])
              : E.call(E.global('select'), [E.const(sel), E.vararg()]));
            break;
          }
          // تابع استدعاء: الحزمة تُجسّد (table.pack) ويُفهرس منها
          clearInfo(b);
          assignReg(stmts, a, E.index(E.var(varName(b), b), E.const(c)));
          break;
        }
        assignReg(stmts, a, E.index(readReg(b), E.const(c)));
        break;
      }
      case 'VARARG': {
        const pack = E.pack([], E.vararg());
        const stmt = assignReg(stmts, a, pack);
        regInfo.set(a, { pack, stmt, blockId });
        break;
      }
      case 'CALL': {
        if (!needReg(b) || !isInt(c)) { bad('CALL operands invalid'); break; }
        const pack = packOfReg(c, stmts, blockId);
        const firstArgReg = pack.items.length && pack.items[0].kind === 'var' ? pack.items[0].reg : null;
        emitCall(stmts, blockId, ins, a, b, [E.expand(pack)], firstArgReg, d);
        break;
      }
      case 'CALL0': case 'CALL1': case 'CALL2': case 'CALL3': {
        if (!needReg(b) || !Array.isArray(c)) { bad(`${op} operands invalid`); break; }
        const argExprs = c.map((reg) => readReg(reg));
        emitCall(stmts, blockId, ins, a, b, argExprs, c.length ? c[0] : null, d);
        break;
      }
      case 'TAILCALL': {
        if (!needReg(a) || !isInt(b)) { bad('TAILCALL operands invalid'); break; }
        const pack = packOfReg(b, stmts, blockId);
        const firstArgReg = pack.items.length && pack.items[0].kind === 'var' ? pack.items[0].reg : null;
        stmts.push({ kind: 'return', values: [makeCallExpr(a, [E.expand(pack)], firstArgReg)] });
        break;
      }
      case 'TAILCALL0': case 'TAILCALL1': case 'TAILCALL2': case 'TAILCALL3': {
        if (!needReg(a) || !Array.isArray(b)) { bad(`${op} operands invalid`); break; }
        const argExprs = b.map((reg) => readReg(reg));
        stmts.push({ kind: 'return', values: [makeCallExpr(a, argExprs, b.length ? b[0] : null)] });
        break;
      }
      case 'RETURN': {
        if (!isInt(a)) { bad('RETURN operand invalid'); break; }
        stmts.push({ kind: 'return', values: [], pack: packOfReg(a, stmts, blockId) });
        break;
      }
      case 'RETURN0':
        stmts.push({ kind: 'return', values: [] });
        break;
      case 'RETURN1':
        stmts.push({ kind: 'return', values: [readReg(a)] });
        break;
      case 'RETURN2':
        stmts.push({ kind: 'return', values: [readReg(a), readReg(b)] });
        break;
      case 'RETURN3':
        stmts.push({ kind: 'return', values: [readReg(a), readReg(b), readReg(c)] });
        break;
      case 'CLOSURE': {
        if (!isInt(b) || b < 1 || b > children.length) { bad(`child proto index ${b} out of range`); assignReg(stmts, a, E.nil()); break; }
        const childRaw = children[b - 1];
        const childCaptures = (childFieldsCache[b - 1] && childFieldsCache[b - 1].captures) || [];
        const childUpNames = childCaptures.map((cap) => {
          if (cap > 0) return varName(cap);
          const idx = -cap;
          return upNames[idx - 1] || `up_${idx}`;
        });
        // كم upvalue يحتاجها الابن منا لأحفاده (دليل تصنيف captures عنده)
        let childNeeds = 0;
        const cf = childFieldsCache[b - 1];
        if (cf && cf.children) {
          for (const grand of cf.children) {
            const gf = identifyProtoFields(grand, g.fieldKeys, {
              map: g.map, argSlots: g.argSlots, ambiguousIds: g.ambiguousIds,
              isRoot: false, childNeedsUpvalues: 0,
            });
            for (const cap of gf.captures || []) if (cap < 0) childNeeds = Math.max(childNeeds, -cap);
          }
        }
        const child = liftProto(childRaw, {
          isRoot: false,
          path: `${env.path}.${b}`,
          upNames: childUpNames,
          reservedNames: new Set(childUpNames),
          childNeedsUpvalues: childNeeds,
        }, g);
        assignReg(stmts, a, E.closure(child));
        break;
      }
      case 'CHECKMETHOD': {
        // إن تبعه استدعاء مباشر بالطريقة، خطأ Lua الطبيعي يكفي
        const next = nextIns;
        const isCallNext = next && ['CALL', 'CALL0', 'CALL1', 'CALL2', 'CALL3'].includes(next.op)
          && next.b === a && !jumpTargets.has(next.pc);
        if (isCallNext) break;
        stmts.push({
          kind: 'if',
          branches: [{
            cond: E.bin('and',
              E.bin('==', E.var(varName(a), a), E.nil()),
              E.bin('or',
                E.bin('==', E.call(E.global('type'), [E.var(varName(b), b)]), E.const('table')),
                E.bin('or',
                  E.bin('==', E.call(E.global('type'), [E.var(varName(b), b)]), E.const('string')),
                  E.bin('==', E.call(E.global('type'), [E.var(varName(b), b)]), E.const('userdata'))))),
            body: [{
              kind: 'expr',
              value: E.call(E.global('error'), [
                E.bin('..', E.bin('..', E.bin('..',
                  E.const("attempt to call missing method '"), E.var(varName(c), c)),
                  E.const("' of ")), E.call(E.global('type'), [E.var(varName(b), b)])),
                E.const(2),
              ]),
            }],
          }],
          elseBody: [],
        });
        break;
      }
      case 'ITERCHECK': {
        const t = () => E.call(E.global('type'), [E.var(varName(a), a)]);
        stmts.push({
          kind: 'if',
          branches: [{
            cond: E.bin('or', E.bin('==', t(), E.const('number')),
              E.bin('or', E.bin('==', t(), E.const('string')), E.bin('==', t(), E.const('boolean')))),
            body: [{
              kind: 'expr',
              value: E.call(E.global('error'), [
                E.bin('..', E.bin('..', E.const('attempt to iterate over a '), t()), E.const(' value')),
                E.const(2),
              ]),
            }],
          }],
          elseBody: [],
        });
        break;
      }
      case 'FORPREP': {
        for (const reg of [a, b, c]) {
          stmts.push({
            kind: 'assign',
            targets: [E.var(varName(reg), reg)],
            values: [E.call(E.global('tonumber'), [E.var(varName(reg), reg)])],
          });
          clearInfo(reg);
        }
        break;
      }
      case 'FORCHECK': {
        const step = () => E.var(varName(d), d);
        assignReg(stmts, a, E.bin('or',
          E.bin('and', E.bin('>', step(), E.const(0)), E.bin('<=', E.var(varName(b), b), E.var(varName(c), c))),
          E.bin('and', E.bin('<=', step(), E.const(0)), E.bin('>=', E.var(varName(b), b), E.var(varName(c), c)))));
        break;
      }
      default: {
        if (BIN_OPS[op]) {
          if (op === 'IDIV') g.warnOnce('idiv', 'IDIV lifted as // (the Lua51 runtime handler is a nil artifact; // is the source operation)');
          assignReg(stmts, a, E.bin(BIN_OPS[op], readReg(b), readReg(c)));
        } else if (UN_OPS[op]) {
          assignReg(stmts, a, E.un(UN_OPS[op], readReg(b)));
        } else if (op === 'ADDSUB') {
          assignReg(stmts, a, E.bin('-', E.bin('+', readReg(b), readReg(c)), readReg(d)));
        } else {
          bad(`opcode ${op} not liftable in straight-line context`);
        }
        break;
      }
    }
  }

  function canMergeTableEntry(info, stmts) {
    // نقل جملة المنشئ لنهاية الكتلة آمن إن لم تُكتب متغيرات المداخل الحالية بينهما
    const idx = stmts.indexOf(info.stmt);
    if (idx < 0) return false;
    const entryVars = new Set();
    info.entries.forEach((en) => {
      if (en.expand) en.expand.items.forEach((i) => varsReadInExpr(i, entryVars));
      else { varsReadInExpr(en.value, entryVars); if (en.key) varsReadInExpr(en.key, entryVars); }
    });
    for (let i = idx + 1; i < stmts.length; i++) {
      for (const v of entryVars) if (stmtAssignsVar(stmts[i], v)) return false;
    }
    return true;
  }
  function moveStmtToEnd(stmts, stmt) {
    const idx = stmts.indexOf(stmt);
    if (idx >= 0 && idx !== stmts.length - 1) {
      stmts.splice(idx, 1);
      stmts.push(stmt);
    }
  }
  function nextPositionalIndex(entries) {
    let n = 1;
    const used = new Set(entries.filter((e) => e.index != null).map((e) => e.index));
    while (used.has(n)) n++;
    return n;
  }
  function emitExpandLoop(stmts, tableReg, startIndex, pack) {
    // var_a[start..] = pack expansion عبر حزمة مجسّدة
    const packName = `__pack_${++packCounter}`;
    stmts.push({
      kind: 'assign',
      targets: [E.var(packName)],
      values: [pack],
    });
    const idxName = `__i_${packCounter}`;
    stmts.push({
      kind: 'fornum',
      varName: idxName,
      init: E.const(1),
      limit: E.index(E.var(packName), E.const('n')),
      step: E.const(1),
      body: [{
        kind: 'assign',
        targets: [E.index(E.var(varName(tableReg), tableReg),
          startIndex === 1 ? E.var(idxName) : E.bin('+', E.const(startIndex - 1), E.var(idxName)))],
        values: [E.index(E.var(packName), E.var(idxName))],
      }],
    });
  }

  function jumpTargetOf(ins) {
    if (!ins.op) return null;
    if (ins.op === 'JMP') return isInt(ins.a) ? ins.a : null;
    if (ins.op === 'JFALSE' || ins.op === 'JTRUE') return isInt(ins.b) ? ins.b : null;
    if (ins.op === 'FORNEXT') return isInt(ins.d) ? ins.d : null;
    return null;
  }

  const insAt = (pc) => instructions[pc - 1] || null;
  const isJumpOp = (op) => ['JMP', 'JFALSE', 'JTRUE', 'FORNEXT', 'ITERNEXT'].includes(op);

  /* ---------- أنماط التحكم ---------- */

  function tryNumericFor(pc, end, ctx) {
    const prep = insAt(pc);
    if (!prep || prep.op !== 'FORPREP') return null;
    const check = insAt(pc + 1);
    const exitJump = insAt(pc + 2);
    if (!check || check.op !== 'FORCHECK' || !exitJump || exitJump.op !== 'JFALSE') return null;
    if (check.b !== prep.a || check.c !== prep.b || check.d !== prep.c) return null;
    if (exitJump.a !== check.a) return null;
    const endPc = exitJump.b;
    if (!isInt(endPc) || endPc <= pc + 2 || endPc > end + 1) return null;
    const next = insAt(endPc - 1);
    if (!next || next.op !== 'FORNEXT' || next.a !== prep.a || next.b !== prep.b) return null;
    const bodyStart = pc + 3;
    if (next.d !== bodyStart && !(bodyStart === endPc - 1 && next.d === bodyStart)) {
      // FORNEXT يقفز لبداية الجسم (بعد تهيئة متغير الحلقة عند وجودها تُعاد)
      if (!isInt(next.d) || next.d < bodyStart || next.d > endPc - 1) return null;
    }
    // تهيئة متغير الحلقة: MOVE/CELL x, ctrl في بداية الجسم
    let loopReg = prep.a;
    let effectiveBodyStart = bodyStart;
    const first = insAt(bodyStart);
    if (first && (first.op === 'MOVE' || first.op === 'CELL') && first.b === prep.a && first.a !== prep.a
      && next.d === bodyStart) {
      loopReg = first.a;
      effectiveBodyStart = bodyStart + 1;
    }
    const body = structureRange(effectiveBodyStart, endPc - 1, {
      ...ctx,
      breakTargets: new Set([...ctx.breakTargets, endPc]),
      continueTargets: new Set([...ctx.continueTargets, endPc - 1]),
    });
    const stepExpr = next.c === 0 ? E.const(1) : E.var(varName(prep.c), prep.c);
    return {
      stmt: {
        kind: 'fornum',
        varName: varName(loopReg),
        init: E.var(varName(prep.a), prep.a),
        limit: E.var(varName(prep.b), prep.b),
        step: stepExpr,
        body,
      },
      nextPc: endPc,
    };
  }

  function tryGenericForIterNext(pc, end, ctx) {
    let iterPc = pc;
    let iterReg;
    const first = insAt(pc);
    if (first && first.op === 'ITERCHECK') {
      iterReg = first.a;
      iterPc = pc + 1;
    }
    const head = insAt(iterPc);
    if (!head || head.op !== 'ITERNEXT' || !Array.isArray(head.d) || head.d.length !== 4) return null;
    if (iterReg !== undefined && head.a !== iterReg) return null;
    const [endPc, sv0, sv1, back0] = head.d;
    if (back0 !== 0 || !isInt(endPc) || endPc <= iterPc + 1 || endPc > end + 1) return null;
    const back = insAt(endPc - 1);
    if (!back || back.op !== 'ITERNEXT' || !Array.isArray(back.d)) return null;
    if (back.a !== head.a || back.b !== head.b || back.c !== head.c) return null;
    if (back.d[0] !== endPc || back.d[1] !== sv0 || back.d[2] !== sv1) return null;
    const bodyStart = iterPc + 1;
    if (back.d[3] !== bodyStart) return null;
    const body = structureRange(bodyStart, endPc - 1, {
      ...ctx,
      breakTargets: new Set([...ctx.breakTargets, endPc]),
      continueTargets: new Set([...ctx.continueTargets, endPc - 1]),
    });
    return {
      stmt: {
        kind: 'forin',
        vars: [varName(Math.abs(sv0)), varName(Math.abs(sv1))],
        exprs: [E.var(varName(head.a), head.a), E.var(varName(head.b), head.b), E.var(varName(head.c), head.c)],
        body,
      },
      nextPc: endPc,
    };
  }

  function tryGenericForCall(pc, end, ctx) {
    let callPc = pc;
    const first = insAt(pc);
    if (first && first.op === 'ITERCHECK') callPc = pc + 1;
    const call = insAt(callPc);
    if (!call || call.op !== 'CALL2' || !Array.isArray(call.c) || call.c.length !== 2 || call.d !== -1) return null;
    const packReg = call.a;
    const iterReg = call.b;
    const [stateReg, controlReg] = call.c;
    if (first && first.op === 'ITERCHECK' && first.a !== iterReg) return null;
    const take1 = insAt(callPc + 1);
    const nilIns = insAt(callPc + 2);
    const eqIns = insAt(callPc + 3);
    const exitJump = insAt(callPc + 4);
    const moveControl = insAt(callPc + 5);
    if (!take1 || take1.op !== 'TAKE' || take1.b !== packReg || take1.c !== 1) return null;
    if (!nilIns || (nilIns.op !== 'NIL' && nilIns.op !== 'NILCLEAR')) return null;
    if (!eqIns || eqIns.op !== 'EQ' || eqIns.b !== take1.a || eqIns.c !== nilIns.a) return null;
    if (!exitJump || exitJump.op !== 'JTRUE' || exitJump.a !== eqIns.a) return null;
    const endPc = exitJump.b;
    if (!isInt(endPc) || endPc <= callPc + 5 || endPc > end + 1) return null;
    if (!moveControl || moveControl.op !== 'MOVE' || moveControl.a !== controlReg || moveControl.b !== take1.a) return null;
    const backJump = insAt(endPc - 1);
    if (!backJump || backJump.op !== 'JMP' || backJump.a !== callPc) return null;
    // أزواج TAKE/MOVE|CELL لمتغيرات الحلقة ثم CLEARs
    let p = callPc + 6;
    const loopVars = [];
    let expectIndex = 1;
    while (p < endPc - 1) {
      const take = insAt(p);
      const init = insAt(p + 1);
      if (take && take.op === 'TAKE' && take.b === packReg && take.c === expectIndex
        && init && (init.op === 'MOVE' || init.op === 'CELL') && init.b === take.a) {
        loopVars.push(init.a);
        expectIndex++;
        p += 2;
      } else break;
    }
    if (!loopVars.length) return null;
    while (p < endPc - 1 && insAt(p) && ['CLEAR', 'NILCLEAR', 'CLEARS'].includes(insAt(p).op)) p++;
    const body = structureRange(p, endPc - 1, {
      ...ctx,
      breakTargets: new Set([...ctx.breakTargets, endPc]),
      continueTargets: new Set([...ctx.continueTargets, endPc - 1]),
    });
    return {
      stmt: {
        kind: 'forin',
        vars: loopVars.map((r) => varName(r)),
        exprs: [E.var(varName(iterReg), iterReg), E.var(varName(stateReg), stateReg), E.var(varName(controlReg), controlReg)],
        body,
      },
      nextPc: endPc,
    };
  }

  function tryWhile(pc, end, ctx) {
    for (let q = pc; q < end; q++) {
      const jump = insAt(q);
      if (!jump || jump.op !== 'JFALSE') continue;
      const endPc = jump.b;
      if (!isInt(endPc) || endPc <= q + 1 || endPc > end + 1) continue;
      const back = insAt(endPc - 1);
      if (!back || back.op !== 'JMP' || back.a !== pc) continue;
      // تعليمات الشرط [pc,q): قفزاتها داخلية فقط (and/or)
      let ok = true;
      for (let i = pc; i < q; i++) {
        const ins = insAt(i);
        if (!ins || !ins.op) { ok = false; break; }
        if (['RETURN', 'RETURN0', 'RETURN1', 'RETURN2', 'RETURN3', 'TAILCALL'].includes(ins.op)
          || ins.op.startsWith('TAILCALL')) { ok = false; break; }
        const t = jumpTargetOf(ins);
        if (t != null && (t < pc || t > q)) { ok = false; break; }
        if (ins.op === 'ITERNEXT' || ins.op === 'FORNEXT') { ok = false; break; }
      }
      if (!ok) continue;
      const condStmts = structureRange(pc, q, ctx);
      const body = structureRange(q + 1, endPc - 1, {
        ...ctx,
        breakTargets: new Set([...ctx.breakTargets, endPc]),
        continueTargets: new Set([...ctx.continueTargets, endPc - 1, pc]),
      });
      return {
        stmt: { kind: 'while', cond: E.var(varName(jump.a), jump.a), condStmts, body },
        nextPc: endPc,
      };
    }
    return null;
  }

  function tryRepeat(pc, end, ctx) {
    for (let m = pc + 1; m < end; m++) {
      const back = insAt(m);
      if (!back || back.op !== 'JMP' || back.a !== pc) continue;
      // قبل القفزة الخلفية: CLEARs ثم JTRUE هدفه بعد القفزة
      let q = m - 1;
      while (q > pc && insAt(q) && ['CLEAR', 'NILCLEAR', 'CLEARS'].includes(insAt(q).op)) q--;
      const leave = insAt(q);
      if (!leave || leave.op !== 'JTRUE' || leave.b !== m + 1) continue;
      // بداية تعليمات الشرط: تتبع اعتماد سجل الشرط للخلف
      const condReg = leave.a;
      const deps = new Set([condReg]);
      let condStart = q;
      for (let i = q - 1; i >= pc; i--) {
        const ins = insAt(i);
        if (!ins || !ins.op || isJumpOp(ins.op)) break;
        const dest = destRegOf(ins);
        if (dest == null || !deps.has(dest)) break;
        // لا نضمّن تعليمة يكتب سجلًا يُقرأ خارج الشرط (مثل عدّاد الجسم)
        if (countRegReads(dest) > countRegReadsInRange(dest, i, q)) break;
        condStart = i;
        for (const src of sourceRegsOf(ins)) deps.add(src);
      }
      let endPc = m + 1;
      while (endPc <= end && insAt(endPc) && ['CLEAR', 'NILCLEAR', 'CLEARS'].includes(insAt(endPc).op)) endPc++;
      const body = structureRange(pc, condStart, {
        ...ctx,
        breakTargets: new Set([...ctx.breakTargets, endPc]),
        continueTargets: new Set([...ctx.continueTargets, condStart]),
      });
      const condStmts = structureRange(condStart, q, ctx);
      return {
        stmt: { kind: 'repeat', body: [...body, ...condStmts], cond: E.var(varName(condReg), condReg) },
        nextPc: endPc,
      };
    }
    return null;
  }

  function destRegOf(ins) {
    if (!ins.op) return null;
    if (['SETTABLE', 'SETGLOBAL', 'SETCELL', 'SETUP', 'CHECKMETHOD', 'ITERCHECK',
      'JMP', 'JFALSE', 'JTRUE', 'RETURN0', 'CLEARS'].includes(ins.op)) return null;
    if (ins.op.startsWith('TAILCALL') || ins.op === 'RETURN') return null;
    return isInt(ins.a) ? ins.a : null;
  }
  function sourceRegsOf(ins) {
    const out = [];
    const add = (v) => { if (isInt(v) && v > 0) out.push(v); if (Array.isArray(v)) v.forEach(add); };
    // تقريب محافظ: كل المعاملات عدا الوجهة والثوابت/الأهداف
    if (['LOAD', 'GLOBAL', 'GLOBALV', 'CLOSURE', 'GETUP'].includes(ins.op)) return out;
    add(ins.b); add(ins.c);
    if (ins.op === 'ADDSUB') add(ins.d);
    return out;
  }
  function countRegReads(reg) {
    return countRegReadsInRange(reg, 1, instructions.length);
  }
  function countRegReadsInRange(reg, from, to) {
    let n = 0;
    for (let pc = from; pc <= to && pc <= instructions.length; pc++) {
      const ins = insAt(pc);
      if (!ins) continue;
      if (sourceRegsOf(ins).includes(reg)) n++;
      if ((ins.op === 'JFALSE' || ins.op === 'JTRUE') && ins.a === reg) n++;
      if (ins.op === 'RETURN1' && ins.a === reg) n++;
      if ((ins.op === 'RETURN2' || ins.op === 'RETURN3') && (ins.a === reg || ins.b === reg || ins.c === reg)) n++;
    }
    return n;
  }

  function tryIf(pc, end, ctx) {
    const jump = insAt(pc);
    if (!jump || (jump.op !== 'JFALSE' && jump.op !== 'JTRUE')) return null;
    const target = jump.b;
    if (!isInt(target) || target <= pc + 1 || target > end + 1) {
      // جسم فارغ: if cond then end
      if (isInt(target) && target === pc + 1) {
        return {
          stmt: {
            kind: 'if',
            branches: [{ cond: condExpr(jump), body: [] }],
            elseBody: [],
          },
          nextPc: target,
        };
      }
      return null;
    }
    const beforeTarget = insAt(target - 1);
    let thenEnd;
    let elseStart = null;
    let endPc;
    // قفزة تخطي else هدفها نهاية الـif (داخل النطاق أو عند حده)؛ قفزة
    // break/continue في جسم then هدفها مخرج الحلقة/موضع القفزة الخلفية.
    // if-else في نهاية جسم حلقة قد يتطابق شكله مع if-continue؛ نفضّل
    // قراءة continue لأنها مكافئة دلاليًا وأوضح.
    if (beforeTarget && beforeTarget.op === 'JMP' && isInt(beforeTarget.a)
      && beforeTarget.a > target && beforeTarget.a <= end + 1 && target - 1 > pc
      && !ctx.breakTargets.has(beforeTarget.a)
      && !ctx.continueTargets.has(beforeTarget.a)) {
      thenEnd = target - 1;
      elseStart = target;
      endPc = beforeTarget.a;
    } else {
      thenEnd = target;
      endPc = target;
    }
    const thenBody = structureRange(pc + 1, thenEnd, {
      ...ctx,
      endTargets: new Set([...ctx.endTargets, endPc]),
    });
    let elseBody = [];
    if (elseStart != null && endPc > elseStart) {
      elseBody = structureRange(elseStart, endPc, {
        ...ctx,
        endTargets: new Set([...ctx.endTargets, endPc]),
      });
    }
    // elseif: جسم else هو if واحد
    const branches = [{ cond: condExpr(jump), body: thenBody }];
    if (elseBody.length === 1 && elseBody[0].kind === 'if') {
      branches.push(...elseBody[0].branches);
      elseBody = elseBody[0].elseBody;
    }
    return { stmt: { kind: 'if', branches, elseBody }, nextPc: endPc };
  }

  function condExpr(jump) {
    const v = E.var(varName(jump.a), jump.a);
    return jump.op === 'JFALSE' ? v : simplifyCond(E.un('not', v));
  }

  /* هيكلة نطاق [start,end) من pcs (1-based، end حصري) */
  function structureRange(start, end, ctx) {
    const stmts = [];
    const blockId = ++blockCounter;
    let pc = start;
    while (pc < end) {
      const ins = insAt(pc);
      if (!ins) throw new Unstructured(`pc ${pc} out of range`);
      if (jumpTargets.has(pc)) clearAllInfo();

      const patterns = [
        () => tryNumericFor(pc, end, ctx),
        () => tryGenericForIterNext(pc, end, ctx),
        () => tryGenericForCall(pc, end, ctx),
        () => tryWhile(pc, end, ctx),
        () => tryRepeat(pc, end, ctx),
      ];
      let matched = null;
      for (const attempt of patterns) {
        matched = attempt();
        if (matched) break;
      }
      if (matched) {
        stmts.push(matched.stmt);
        pc = matched.nextPc;
        clearAllInfo();
        continue;
      }

      if (ins.op === 'JFALSE' || ins.op === 'JTRUE') {
        const ifResult = tryIf(pc, end, ctx);
        if (!ifResult) throw new Unstructured(`conditional jump at pc ${pc} does not structure`);
        stmts.push(ifResult.stmt);
        pc = ifResult.nextPc;
        clearAllInfo();
        continue;
      }
      if (ins.op === 'JMP') {
        const target = ins.a;
        if (ctx.breakTargets.has(target)) {
          stmts.push({ kind: 'break' });
          pc++;
          if (pc < end) throw new Unstructured(`instructions after break jump at pc ${ins.pc}`);
          break;
        }
        if (ctx.continueTargets.has(target)) {
          stmts.push({ kind: 'continue' });
          pc++;
          if (pc < end) throw new Unstructured(`instructions after continue jump at pc ${ins.pc}`);
          break;
        }
        if ((ctx.endTargets.has(target) || target === end) && pc === end - 1) {
          pc = end;
          break;
        }
        throw new Unstructured(`jump at pc ${pc} to ${target} does not structure`);
      }
      if (ins.op === 'FORNEXT' || ins.op === 'ITERNEXT') {
        throw new Unstructured(`${ins.op} at pc ${pc} outside recognized loop pattern`);
      }
      translateStraight(ins, stmts, blockId, insAt(pc + 1));
      pc++;
      // بعد return/tailcall لا يصح إلا قفزة نهاية الكتلة
      const last = stmts[stmts.length - 1];
      if (last && last.kind === 'return' && pc < end) {
        const next = insAt(pc);
        if (!(next && next.op === 'JMP' && pc === end - 1
          && (ctx.endTargets.has(next.a) || next.a === end || ctx.breakTargets.has(next.a)))) {
          throw new Unstructured(`instructions after return at pc ${ins.pc}`);
        }
      }
    }
    if (pc > end) throw new Unstructured(`range overshoot ${start}..${end} -> ${pc}`);
    return stmts;
  }

  /* وضع goto المسطّح: كل تعليمة بجملها، labels عند أهداف القفز */
  function flatLift() {
    const stmts = [];
    const blockId = ++blockCounter;
    const labelOf = (pc) => `__pc_${pc}`;
    for (const ins of instructions) {
      if (jumpTargets.has(ins.pc)) {
        stmts.push({ kind: 'label', label: labelOf(ins.pc) });
        clearAllInfo();
      }
      const { op, a, b, c, d } = ins;
      switch (op) {
        case 'JMP':
          stmts.push({ kind: 'goto', label: labelOf(a) });
          break;
        case 'JFALSE':
          stmts.push({
            kind: 'if',
            branches: [{ cond: E.un('not', E.var(varName(a), a)), body: [{ kind: 'goto', label: labelOf(b) }] }],
            elseBody: [],
          });
          break;
        case 'JTRUE':
          stmts.push({
            kind: 'if',
            branches: [{ cond: E.var(varName(a), a), body: [{ kind: 'goto', label: labelOf(b) }] }],
            elseBody: [],
          });
          break;
        case 'FORNEXT': {
          const stepExpr = c === 0 ? E.const(1) : E.var(varName(c), c);
          stmts.push({
            kind: 'assign',
            targets: [E.var(varName(a), a)],
            values: [E.bin('+', E.var(varName(a), a), stepExpr)],
          });
          const cond = c === 0
            ? E.bin('<=', E.var(varName(a), a), E.var(varName(b), b))
            : E.bin('and',
              E.bin('==', E.var(varName(a), a), E.var(varName(a), a)),
              E.bin('or',
                E.bin('and', E.bin('>', E.var(varName(c), c), E.const(0)), E.bin('<=', E.var(varName(a), a), E.var(varName(b), b))),
                E.bin('and', E.bin('<', E.var(varName(c), c), E.const(0)), E.bin('>=', E.var(varName(a), a), E.var(varName(b), b)))));
          stmts.push({
            kind: 'if',
            branches: [{ cond, body: [{ kind: 'goto', label: labelOf(d) }] }],
            elseBody: [],
          });
          clearAllInfo();
          break;
        }
        case 'ITERNEXT': {
          if (!Array.isArray(d) || d.length !== 4) { stmts.push(unresolved(ins, 'ITERNEXT operand invalid')); break; }
          const v1 = `__v1_${ins.pc}`;
          const v2 = `__v2_${ins.pc}`;
          stmts.push({
            kind: 'assign',
            targets: [E.var(v1), E.var(v2)],
            values: [E.call(E.var(varName(a), a), [E.var(varName(b), b), E.var(varName(c), c)])],
          });
          stmts.push({
            kind: 'if',
            branches: [{
              cond: E.bin('==', E.var(v1), E.nil()),
              body: [{ kind: 'goto', label: labelOf(d[0]) }],
            }],
            elseBody: [],
          });
          stmts.push({ kind: 'assign', targets: [E.var(varName(c), c)], values: [E.var(v1)] });
          stmts.push({ kind: 'assign', targets: [E.var(varName(Math.abs(d[1])), Math.abs(d[1]))], values: [E.var(v1)] });
          stmts.push({ kind: 'assign', targets: [E.var(varName(Math.abs(d[2])), Math.abs(d[2]))], values: [E.var(v2)] });
          if (d[3]) stmts.push({ kind: 'goto', label: labelOf(d[3]) });
          clearAllInfo();
          break;
        }
        default:
          translateStraight(ins, stmts, blockId, insAt(ins.pc + 1));
          break;
      }
    }
    const endPc = instructions.length + 1;
    if (jumpTargets.has(endPc)) stmts.push({ kind: 'label', label: labelOf(endPc) });
    return stmts;
  }

  let stmts;
  let structured = true;
  try {
    stmts = structureRange(1, instructions.length + 1, {
      breakTargets: new Set(), continueTargets: new Set(), endTargets: new Set(),
    });
    g.structuredProtos++;
  } catch (err) {
    if (!(err instanceof Unstructured)) throw err;
    structured = false;
    g.gotoProtos++;
    g.warn(`${env.path}: control flow did not structure (${err.message}); emitted labeled goto fallback (Lua 5.2+ goto, not Luau)`);
    clearAllInfo();
    // إعادة ضبط آثار المحاولة الأولى: unresolved مكررة تُصفّى بالمفتاح،
    // لكن markers قد تضاعفت؛ نعيد حسابها من قائمة unresolved لاحقًا
    stmts = flatLift();
  }

  const allVarReads = new Set();
  const collectReads = (block) => {
    for (const s of block) {
      for (const e of stmtOwnExprs(s)) {
        for (const v of varsReadInExpr(e)) allVarReads.add(v);
        walkExpr(e, (x) => {
          if (x.kind === 'closure') {
            x.child.upNames.forEach((u) => allVarReads.add(u));
            collectReads(x.child.stmts);
          }
        });
      }
      for (const b of stmtNestedBlocks(s)) collectReads(b);
    }
  };
  collectReads(stmts);
  const cleanupOpts = { nonInlinable, cellVars: cellVarNames, allVarReads, isTop: true, capturedNames: capturedNames(stmts) };
  stmts = cleanupBlock(stmts, cleanupOpts);

  // حذف return فارغ أخير
  while (stmts.length && stmts[stmts.length - 1].kind === 'return'
    && !stmts[stmts.length - 1].pack && stmts[stmts.length - 1].values.length === 0) {
    stmts.pop();
  }

  // تحويل أول إسناد في الكتلة العلوية إلى local (بلا goto، وبلا قراءة سابقة)
  const converted = new Set();
  if (structured) {
    const firstAssignAt = new Map();
    const readBefore = new Set();
    const scanBlock = (block, isTop) => {
      block.forEach((s, i) => {
        for (const e of stmtOwnExprs(s)) {
          for (const v of varsReadInExpr(e)) {
            if (!firstAssignAt.has(v)) readBefore.add(v);
          }
        }
        if (s.kind === 'assign') {
          for (const t of s.targets) {
            if (t.kind === 'var' && !firstAssignAt.has(t.name)) {
              firstAssignAt.set(t.name, isTop ? s : null);
            }
          }
        }
        for (const b of stmtNestedBlocks(s)) scanBlock(b, false);
        void i;
      });
    };
    scanBlock(stmts, true);
    for (const [name, stmt] of firstAssignAt) {
      if (!stmt) continue;
      if (readBefore.has(name)) continue;
      if (paramNames.includes(name) || upNames.includes(name)) continue;
      if (!/^(var_|__pack_)/.test(name)) continue;
      // كل أهداف الإسناد يجب أن تكون قابلة للتحويل معًا
      if (stmt.targets.every((t) => t.kind === 'var'
        && firstAssignAt.get(t.name) === stmt && !readBefore.has(t.name))) {
        stmt.localDecl = true;
        stmt.targets.forEach((t) => converted.add(t.name));
      }
    }
  }

  // المتغيرات المعلنة في رأس الدالة
  const declared = new Set();
  const collectDeclared = (block, loopVars = new Set()) => {
    for (const s of block) {
      for (const e of stmtOwnExprs(s)) {
        for (const v of varsReadInExpr(e)) {
          if (/^(var_|__pack_|__v[12]_)/.test(v) && !loopVars.has(v)) declared.add(v);
        }
      }
      if (s.kind === 'assign') {
        for (const t of s.targets) {
          if (t.kind === 'var' && /^(var_|__pack_|__v[12]_)/.test(t.name) && !s.localDecl
            && !loopVars.has(t.name)) {
            declared.add(t.name);
          }
        }
      }
      const innerLoopVars = new Set(loopVars);
      if (s.kind === 'fornum') innerLoopVars.add(s.varName);
      if (s.kind === 'forin') s.vars.forEach((v) => innerLoopVars.add(v));
      for (const b of stmtNestedBlocks(s)) collectDeclared(b, innerLoopVars);
    }
  };
  collectDeclared(stmts);
  for (const name of [...paramNames, ...upNames, ...converted]) declared.delete(name);
  // متغير حلقة قد يُقرأ خارجها كسجل؛ إبقاؤه معلنًا آمن لكنه يظلّل... لا:
  // إعلان local بنفس اسم متغير for في نفس النطاق يجعل جسم الحلقة يرى متغير
  // الحلقة (الأقرب) والقراءات بعدها ترى الخارجي. هذا صحيح دلاليًا.
  let declaredVars = [...declared].sort((x, y) => {
    const nx = parseInt((x.match(/_(\d+)/) || [])[1] || '0', 10);
    const ny = parseInt((y.match(/_(\d+)/) || [])[1] || '0', 10);
    return nx - ny || x.localeCompare(y);
  });

  const beautified = beautifyProto(stmts, {
    paramNames, upNames, declaredVars, stats: g.beautify,
  });
  stmts = beautified.stmts;
  declaredVars = beautified.declaredVars;
  if (beautified.paramNames) paramNames = beautified.paramNames;

  return {
    stmts,
    paramNames,
    vararg: fields.vararg,
    upNames,
    declaredVars,
    structured,
    fields: {
      fieldKeysUsed: fields.fieldKeysUsed,
      maxRegister: fields.maxRegister,
      line: fields.line,
      name: fields.name,
      vararg: fields.vararg,
      params: params.length,
      captures: captures.length,
      constants: constants.length,
      children: children.length,
      instructions: instructions.length,
    },
  };
}

/* ------------------------------------------------------------------ */
/* واجهات عليا                                                         */
/* ------------------------------------------------------------------ */

function countProtoTree(rawRoot, opcodeInfo) {
  const seen = new Set();
  let protos = 0;
  let instructions = 0;
  const visit = (raw, isRoot) => {
    if (!isTable(raw) || seen.has(raw)) return;
    seen.add(raw);
    protos++;
    const fields = identifyProtoFields(raw, opcodeInfo.fieldKeys || {}, {
      map: opcodeInfo.map, argSlots: opcodeInfo.argSlots,
      ambiguousIds: new Set(opcodeInfo.unresolved || []),
      isRoot, childNeedsUpvalues: 0,
    });
    instructions += fields.code ? fields.code.length : 0;
    for (const child of fields.children || []) visit(child, false);
  };
  visit(rawRoot, true);
  return { protos, instructions };
}

/*
 * رفع شجرة proto خام مباشرة (واجهة اختبار داخلية مكشوفة).
 * rawRootProto: جدول proto بمفاتيح حقول عشوائية كما يعيد بناءه الـshards.
 * opcodeInfo: {map:{id:name}, argSlots:{a,b,c,d}, fieldKeys?, countKey?, unresolved?:[ids]}
 */
function liftProtoTree(rawRootProto, opcodeInfo, options = {}) {
  const warnings = [];
  const g = {
    map: (opcodeInfo && opcodeInfo.map) || {},
    argSlots: (opcodeInfo && opcodeInfo.argSlots) || null,
    fieldKeys: (opcodeInfo && opcodeInfo.fieldKeys) || {},
    countKey: opcodeInfo ? opcodeInfo.countKey : null,
    ambiguousIds: new Set((opcodeInfo && opcodeInfo.unresolved) || []),
    unresolved: [],
    unresolvedKeys: new Set(),
    warnings,
    warnedOnce: new Set(),
    warn(msg) { if (!warnings.includes(msg)) warnings.push(msg); },
    warnOnce(key, msg) { if (!this.warnedOnce.has(key)) { this.warnedOnce.add(key); this.warn(msg); } },
    markers: 0,
    partial: false,
    structuredProtos: 0,
    gotoProtos: 0,
    ambiguousNilClear: 0,
    protoNames: [],
    nextProtoId: 0,
    beautify: {
      semanticNames: 0, renumbered: 0, guardsFolded: 0, aliasesRemoved: 0,
      deadRemoved: 0, methodCalls: 0, functionDefs: 0, loopVarsNamed: 0,
      localsConverted: 0, storedClosuresFolded: 0, packFolds: 0, paramNames: 0,
    },
  };

  const header = [
    '-- Reconstructed by the Prometheus-Rust lifter from VM bytecode.',
    '-- This is reconstructed pseudo-source, not the original source:',
    '-- names inferred from usage evidence, else synthetic var_N/arg_N.',
  ];

  const slots = g.argSlots;
  const slotsOk = slots && ['a', 'b', 'c', 'd'].every((k) => isInt(slots[k]))
    && new Set([slots.a, slots.b, slots.c, slots.d]).size === 4
    && [slots.a, slots.b, slots.c, slots.d].every((v) => v >= 2 && v <= 5);
  if (!slotsOk || !Object.keys(g.map).length || !isTable(rawRootProto)) {
    warnings.push('opcode map / arg slots / proto missing; cannot lift (fail-closed)');
    return {
      code: [...header, '-- [partial: no liftable proto; opcode map / arg slots / proto missing]', '-- No code was lifted. This file is a labeled partial, not recovered source.', ''].join('\n'),
      stats: { instructions: 0, protos: 0, unresolved: [], markers: 1 },
      partial: true,
      warnings,
    };
  }
  if (g.countKey == null) warnings.push('countKey not recovered; pack semantics lifted from opcode templates only');

  const treeStats = countProtoTree(rawRootProto, opcodeInfo);
  const root = liftProto(rawRootProto, {
    isRoot: true, path: 'root', upNames: [], reservedNames: new Set(), childNeedsUpvalues: 0,
  }, g);

  if (g.ambiguousNilClear > 0) {
    header.push('-- NIL and CLEAR are indistinguishable in the runtime handler');
    header.push('-- (both R[a] = nil); both lift to `= nil`.');
  }
  if (g.gotoProtos > 0) {
    header.push('-- WARNING: some protos use labeled goto fallback (Lua 5.2+, not Luau).');
  }
  if (g.partial) {
    header.push('-- WARNING: partial reconstruction; see unresolved markers.');
  }

  const body = renderFunctionBody(root, '');
  const code = `${header.join('\n')}\n${body}${body ? '\n' : ''}`;

  return {
    code,
    stats: {
      instructions: treeStats.instructions,
      protos: treeStats.protos,
      unresolved: g.unresolved,
      markers: g.unresolved.length,
      structuredProtos: g.structuredProtos,
      gotoProtos: g.gotoProtos,
      ambiguousNilClear: g.ambiguousNilClear,
      protoNames: g.protoNames,
      beautify: g.beautify,
      rootFields: root.fields,
      argSlots: g.argSlots,
      countKey: g.countKey,
      fieldKeys: g.fieldKeys,
    },
    partial: g.partial,
    warnings,
  };
}

/*
 * الواجهة الرئيسية: سورس ملف Prometheus-Rust -> Luau مرفوع.
 * لا تنفيذ للعينة: استخراج ثابت + استرجاع خريطة opcodes + رفع.
 */
function liftPrometheusRust(source, options = {}) {
  const extract = options.extract || extractPrometheusRust(source);
  const opcodeInfo = options.opcodeInfo || recoverOpcodeMap(source, options.opcodeOptions || {});
  const warnings = [];
  for (const e of extract.errors || []) warnings.push(`extract: ${e.code}: ${e.message}`);

  const rootProto = extract.proto && isTable(extract.proto[1]) ? extract.proto[1] : null;
  if (!rootProto || !opcodeInfo.argSlots || !Object.keys(opcodeInfo.map || {}).length) {
    // Never deliver an error(...)-only file: when proto/opcode recovery
    // fails on a detected sample, return a labeled partial carrying the
    // reason and every string constant extraction did recover, so the
    // user gets honest, usable output instead of a runtime error stub.
    const missing = [
      !rootProto ? 'proto' : null,
      !opcodeInfo.argSlots ? 'opcode arg slots' : null,
      !Object.keys(opcodeInfo.map || {}).length ? 'opcode map' : null,
    ].filter(Boolean).join(', ');
    const parseError = opcodeInfo.stats && opcodeInfo.stats.parseError;
    warnings.push(`proto/opcode recovery failed (${missing}); labeled partial returned (fail-closed)`);
    const header = [
      '-- Reconstructed by the Prometheus-Rust lifter from VM bytecode.',
      '-- This is reconstructed pseudo-source, not the original source.',
      `-- [partial: proto/opcode recovery failed (${missing}); no code lifted]`,
    ];
    if (parseError) header.push(`-- [opcode recovery parse error: ${String(parseError).replace(/[\r\n]+/g, ' ')}]`);
    const recovered = extract.strings instanceof Map ? [...extract.strings.values()] : [];
    const printable = recovered.filter((v) => typeof v === 'string' && v.length > 0 && v.length <= 512
      && !/[^\x20-\x7e\t]/.test(v));
    if (printable.length) {
      header.push(`-- Recovered string constants (${printable.length}):`);
      for (const v of printable.slice(0, 200)) {
        header.push(`--   ${JSON.stringify(v)}`);
      }
      if (printable.length > 200) header.push(`--   ... and ${printable.length - 200} more`);
    }
    header.push('');
    return {
      code: `${header.join('\n')}\n`,
      stats: {
        instructions: 0, protos: 0, unresolved: [], markers: 1,
        detected: !!extract.detected,
        opcodeStats: opcodeInfo.stats || null,
        recoveredStrings: printable.length,
      },
      partial: true,
      warnings,
    };
  }

  const result = liftProtoTree(rootProto, opcodeInfo, options);
  result.warnings = [...warnings, ...result.warnings];
  result.stats.detected = !!extract.detected;
  result.stats.presetGuess = extract.stats ? extract.stats.presetGuess : null;
  result.stats.opcodeUnresolvedIds = opcodeInfo.unresolved || [];
  return result;
}

module.exports = {
  liftPrometheusRust,
  _internals: {
    liftProtoTree,
    identifyProtoFields,
    decodeInstructions,
  },
};
