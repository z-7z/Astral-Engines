'use strict';
/* Prometheus-Rust format decoder. Based on Prometheus by Elias Oelschner,
 * https://github.com/prometheus-lua/Prometheus (format analysis only;
 * no obfuscator code is included or executed). Static analysis only:
 * submitted samples are never executed by this module. */
/*
 * rust-opcodes.js — استرجاع خريطة opcode->دلالة لمخرجات prostone4/Prometheus-Rust
 * بتحليل ثابت فقط (لا تنفيذ للعينة).
 *
 * الفكرة: الـruntime المولّد (vm/runtime.rs + runtime_dispatch.rs +
 * runtime_calls.rs) يبني حلقة loop(P,U,F,R,V,st,base) فيها شجرة بحث ثنائية
 * `if opcode<=split` تنتهي بأوراق `if opcode==id then <fetch b/c/d> <handler>
 * else badop(opcode) end`. الـids وخانات الأرگومنتات مبدّلة لكل ملف
 * (vm/layout.rs)، لكن أجسام الـhandlers ثابتة القالب. لذا:
 *   1. نفك آلات flatten_dispatch التسلسلية (state=1..N) إن وجدت.
 *   2. نجد شجرة الـdispatch بنيويًا (أوراق ==id مع else badop).
 *   3. نحدّد متغيرات code/pc/I/opcode/a من مقدمة حلقة الـwhile، و
 *      P/U/F/R/V/st/base من مواضع بارامترات loop (مع تحقق من مقدمة الدالة)،
 *      و b/c/d وخاناتها من جلب بداية كل handler (الترتيب دائمًا b ثم c ثم d).
 *   4. نطابق جسم كل handler بقالب دلالته (الأسماء المجهولة — natives وسلاسل
 *      مرفوعة — تُعامل كـ"أي اسم" مع الحفاظ على علاقات التساوي البنيوية).
 *
 * غموض معروف: NIL و CLEAR جسماهما متطابقان حرفيًا (`R[a]=nil` بلا جلب b/c/d)
 * فلا يُسند أيٌّ منهما؛ يبقى الـidان في unresolved مع stats.ambiguous.
 * IDIV في Lua51 جسمه `R[a]=nil` أيضًا لكنه يجلب b,c فيُميَّز بالجلب.
 *
 * الاستعمال: const { recoverOpcodeMap } = require('./opcodes');
 *   recoverOpcodeMap(source, { parse?, parserPath? })
 *   -> { map:{id:name}, argSlots:{a,b,c,d}|null, countKey:number|null,
 *        fieldKeys:{code?,constants?,children?,captures?},
 *        stats:{...}, unresolved:[ids] }
 * ملف بلا dispatch (عادي/غير Rust) يعيد map فارغة و stats.dispatchFound=false.
 */

const fs = require('fs');
const path = require('path');

const SEMANTIC_NAMES = [
  'LOAD', 'NIL', 'MOVE', 'CLEAR', 'CELL', 'GETCELL', 'SETCELL', 'GETUP',
  'SETUP', 'GLOBAL', 'GLOBALV', 'SETGLOBAL', 'ITERCHECK', 'GETTABLE',
  'GETSORT', 'CHECKMETHOD', 'SETTABLE', 'TABLE', 'EXPAND', 'ARGS', 'TAKE',
  'VARARG', 'CALL', 'RETURN', 'TAILCALL', 'CLOSURE', 'JMP', 'JFALSE',
  'JTRUE', 'ADD', 'SUB', 'MUL', 'DIV', 'IDIV', 'MOD', 'POW', 'CONCAT',
  'LT', 'LE', 'GT', 'GE', 'EQ', 'NE', 'NOT', 'NEG', 'LEN', 'FORPREP',
  'FORCHECK', 'FORNEXT', 'CLEARS', 'CALL0', 'CALL1', 'CALL2', 'CALL3',
  'TAILCALL0', 'TAILCALL1', 'TAILCALL2', 'TAILCALL3', 'RETURN0', 'RETURN1',
  'RETURN2', 'RETURN3', 'ITERNEXT', 'ADDSUB',
];

function loadParse(options) {
  if (options && typeof options.parse === 'function') return options.parse;
  const candidates = [];
  if (options && options.parserPath) candidates.push(options.parserPath);
  if (process.env.PROM_RUST_PARSER) candidates.push(process.env.PROM_RUST_PARSER);
  candidates.push(
    path.join(__dirname, '../lua/parser.js'),
    path.join(__dirname, 'parser.js'),
  );
  for (const c of candidates) {
    try {
      if (fs.existsSync(c)) return require(c).parse;
    } catch (_) { /* جرّب التالي */ }
  }
  throw new Error('rust-opcodes: lua parser not found; pass {parse} or {parserPath}');
}

/* ---------- أدوات AST ---------- */
const unparen = (n) => { while (n && n.kind === 'Paren') n = n.expression; return n; };
const isName = (n, name) => {
  n = unparen(n);
  return !!n && n.kind === 'Name' && (name === undefined || n.name === name);
};
const nameOf = (n) => { n = unparen(n); return n && n.kind === 'Name' ? n.name : null; };
// قيمة عددية حرفية، تشمل السالب الأحادي: -8732370
function numVal(n) {
  n = unparen(n);
  if (!n) return null;
  if (n.kind === 'Number') return n.value;
  if (n.kind === 'Unary' && n.operator === '-') {
    const v = numVal(n.argument);
    return v === null ? null : -v;
  }
  return null;
}
const isNil = (n) => { n = unparen(n); return !!n && n.kind === 'Nil'; };
// Index(baseName, keyNode) -> keyNode أو null
function indexKey(n, baseName) {
  n = unparen(n);
  if (!n || n.kind !== 'Index' || !isName(n.base, baseName)) return null;
  return unparen(n.index);
}
// R[operand] حيث operand اسم متغير
const isRegIdx = (n, regName, operandName) => {
  const k = indexKey(n, regName);
  return !!k && isName(k, operandName);
};
const isIdxNum = (n, baseName, num) => {
  const k = indexKey(n, baseName);
  return !!k && numVal(k) === num;
};
// جملة إسناد وحيدة الهدف والقيمة -> [target, expr]
function assign1(stmt) {
  if (!stmt || stmt.kind !== 'Assignment') return null;
  if (stmt.targets.length !== 1 || stmt.expressions.length !== 1) return null;
  return [unparen(stmt.targets[0]), unparen(stmt.expressions[0])];
}
function walk(node, fn, parent) {
  if (!node || typeof node !== 'object') return;
  if (Array.isArray(node)) { for (const x of node) walk(x, fn, parent); return; }
  if (node.kind) { fn(node, parent || null); parent = node; }
  for (const k of Object.keys(node)) {
    if (k === 'kind') continue;
    walk(node[k], fn, parent);
  }
}

/* ---------- فك flatten_dispatch ----------
 * الشكل (steps/mod.rs flatten_method): جسم دالة =
 *   [local hoisted...] [local function ...] local state=1
 *   while true do <شجرة if state<=mid> end
 * كل ورقة = جملة واحدة + state=idx+2 (أو break في الأخيرة، أو return بلا
 * إسناد حالة). الترتيب التسلسلي 1..N بلا خلط، فإعادة الترتيب تافهة.
 * التحقق صارم (تسلسل إسنادات الحالة وقيم split) حتى لا نفك كودًا عاديًا. */
function parseStateTree(block, state, leaves) {
  const stmts = block.statements;
  if (stmts.length === 1 && stmts[0].kind === 'If' && !stmts[0].elseIfs.length
      && stmts[0].elseBody) {
    const c = unparen(stmts[0].condition);
    if (c.kind === 'Binary' && c.operator === '<=' && isName(c.lhs, state)
        && numVal(c.rhs) !== null) {
      const before = leaves.length;
      if (!parseStateTree(stmts[0].body, state, leaves)) return false;
      // split = mid، واليسار يغطي الحالات before+1..mid
      if (numVal(c.rhs) !== leaves.length) return false;
      if (before >= leaves.length) return false;
      return parseStateTree(stmts[0].elseBody, state, leaves);
    }
  }
  leaves.push(stmts);
  return true;
}

function tryUnflatten(block) {
  const stmts = block.statements;
  if (stmts.length < 2) return null;
  const last = stmts[stmts.length - 1];
  const decl = stmts[stmts.length - 2];
  if (!last || last.kind !== 'While' || unparen(last.condition).kind !== 'True') return null;
  if (!decl || decl.kind !== 'LocalDeclaration' || decl.names.length !== 1
      || decl.expressions.length !== 1 || numVal(decl.expressions[0]) !== 1) return null;
  const state = decl.names[0];
  const hoisted = stmts.slice(0, -2);
  if (!hoisted.every((s) => s.kind === 'LocalDeclaration' || s.kind === 'LocalFunction')) {
    return null;
  }
  const leaves = [];
  if (!parseStateTree(last.body, state, leaves) || leaves.length < 2) return null;
  const out = [...hoisted];
  for (let i = 0; i < leaves.length; i++) {
    const leaf = [...leaves[i]];
    const tail = leaf[leaf.length - 1];
    const a = tail && assign1(tail);
    if (a && isName(a[0], state) && numVal(a[1]) === i + 2) {
      leaf.pop();
    } else if (tail && tail.kind === 'Break' && i === leaves.length - 1) {
      leaf.pop();
    } else if (tail && tail.kind === 'Return') {
      // حالة طرفية: return كما هو بلا إسناد حالة
    } else {
      return null;
    }
    // لا يجوز أن يبقى إسناد للحالة داخل الجملة المسترجعة
    let bad = false;
    walk(leaf, (n) => {
      if (n.kind === 'Assignment' && n.targets.some((t) => isName(t, state))) bad = true;
    });
    if (bad) return null;
    out.push(...leaf);
  }
  return out;
}

function unflattenAll(ast) {
  let count = 0;
  (function rec(node) {
    if (!node || typeof node !== 'object') return;
    if (Array.isArray(node)) { node.forEach(rec); return; }
    for (const k of Object.keys(node)) {
      if (k !== 'kind') rec(node[k]);
    }
    if (node.kind === 'Block') {
      const out = tryUnflatten(node);
      if (out) { node.statements = out; count++; }
    }
  })(ast);
  return count;
}

/* ---------- إيجاد شجرة الـdispatch ---------- */
// يعيد [{id, body}] إن كانت العقدة شجرة dispatch كاملة الشكل، وإلا null.
function parseDispatchTree(node, opcodeVar) {
  if (!node || node.kind !== 'If' || node.elseIfs.length || !node.elseBody) return null;
  const c = unparen(node.condition);
  if (!c || c.kind !== 'Binary' || !isName(c.lhs, opcodeVar)) return null;
  const v = numVal(c.rhs);
  if (v === null) return null;
  if (c.operator === '==') {
    if (!Number.isInteger(v) || v < 1 || v > 64) return null;
    const els = node.elseBody.statements;
    if (els.length !== 1 || els[0].kind !== 'CallStatement') return null;
    const call = unparen(els[0].expression);
    if (!call || call.kind !== 'Call' || !isName(call.base)
        || call.args.length !== 1 || !isName(call.args[0], opcodeVar)) return null;
    return [{ id: v, body: node.body, badop: nameOf(call.base) }];
  }
  if (c.operator === '<=') {
    const l = node.body.statements;
    const r = node.elseBody.statements;
    if (l.length !== 1 || r.length !== 1) return null;
    const left = parseDispatchTree(l[0], opcodeVar);
    const right = parseDispatchTree(r[0], opcodeVar);
    if (!left || !right) return null;
    // كل ids اليسار <= split < ids اليمين (شجرة بحث صحيحة)
    if (!left.every((x) => x.id <= v) || !right.every((x) => x.id > v)) return null;
    return left.concat(right);
  }
  return null;
}

function findDispatch(ast) {
  const parents = new Map();
  const candidates = [];
  walk(ast, (node, parent) => {
    parents.set(node, parent);
    if (node.kind === 'If') {
      const c = unparen(node.condition);
      if (c && c.kind === 'Binary' && c.operator === '<=' && isName(c.lhs)) {
        const leaves = parseDispatchTree(node, nameOf(c.lhs));
        if (leaves && leaves.length >= 16) {
          const ids = leaves.map((x) => x.id);
          if (new Set(ids).size === ids.length
              && new Set(leaves.map((x) => x.badop)).size === 1) {
            candidates.push({ root: node, opcodeVar: nameOf(c.lhs), leaves });
          }
        }
      }
    }
  });
  if (!candidates.length) return null;
  candidates.sort((a, b) => b.leaves.length - a.leaves.length);
  const best = candidates[0];
  best.parents = parents;
  return best;
}

/* ---------- تحديد الأدوار من بنية الحلقة ---------- */
function identifyRoles(ast, dispatch) {
  const { root, opcodeVar, parents } = dispatch;
  // الأسلاف: While ثم Function
  let whileNode = null;
  let fnNode = null;
  let cur = parents.get(root);
  const chain = [];
  while (cur) {
    chain.push(cur);
    if (!whileNode && cur.kind === 'While') whileNode = cur;
    if (cur.kind === 'Function') { fnNode = cur; break; }
    cur = parents.get(cur);
  }
  if (!whileNode || !fnNode) return null;

  // مقدمة الـwhile قبل جذر الـdispatch:
  //   I = code[pc]; pc = pc+1; opcode = I[1]; a = I[slotA]; [if opcode<0 ... %65]
  const wstmts = whileNode.body.statements;
  const rootIdx = wstmts.indexOf(root);
  const pre = rootIdx >= 0 ? wstmts.slice(0, rootIdx) : wstmts;
  let I = null; let code = null; let pc = null; let aVar = null; let slotA = null;
  let lineBase = null;
  for (let i = 0; i < pre.length; i++) {
    const a1 = assign1(pre[i]);
    if (a1 && isName(a1[0], opcodeVar) && isIdxNum(a1[1], nameOf(unparen(a1[1]).base), 1)) {
      I = nameOf(unparen(a1[1]).base);
      // ما قبلها: I = code[pc] و pc = pc+1
      for (let j = 0; j < i; j++) {
        const aj = assign1(pre[j]);
        if (!aj) continue;
        if (isName(aj[0], I) && unparen(aj[1]).kind === 'Index'
            && isName(unparen(aj[1]).base) && isName(unparen(aj[1]).index)) {
          code = nameOf(unparen(aj[1]).base);
          pc = nameOf(unparen(aj[1]).index);
        }
      }
      // ما بعدها: a = I[slot]
      for (let j = i + 1; j < pre.length; j++) {
        const aj = assign1(pre[j]);
        if (aj && isName(aj[0]) && unparen(aj[1]).kind === 'Index'
            && isName(unparen(aj[1]).base, I)) {
          const s = numVal(unparen(aj[1]).index);
          if (s >= 2 && s <= 5) { aVar = nameOf(aj[0]); slotA = s; }
        }
        if (pre[j].kind === 'If') {
          walk(pre[j], (n) => {
            if (n.kind === 'Binary' && n.operator === '%' && isName(n.lhs, opcodeVar)) {
              lineBase = numVal(n.rhs);
            }
          });
        }
      }
      break;
    }
  }
  if (!I || !code || !pc || !aVar) return null;
  // تحقق pc = pc+1
  const pcInc = pre.some((s) => {
    const a1 = assign1(s);
    if (!a1 || !isName(a1[0], pc)) return false;
    const e = unparen(a1[1]);
    return e.kind === 'Binary' && e.operator === '+' && isName(e.lhs, pc)
      && numVal(e.rhs) === 1;
  });
  if (!pcInc) return null;

  const roles = { opcode: opcodeVar, I, code, pc, a: aVar };
  const fieldKeys = {};
  let rolesSource = 'inferred';

  // المسار الأساسي: loop(P,U,F,R,V,st,base) — 7 بارامترات بمواضع ثابتة،
  // مع تحقق أن code/K يُجلبان من P بمفاتيح حقول كبيرة في مقدمة الدالة.
  if (fnNode.params.length === 7) {
    const [P, U, F, R, V, st, base] = fnNode.params;
    let K = null;
    const bodyStmts = fnNode.body.statements;
    const whileIdx = bodyStmts.indexOf(whileNode);
    const fnPre = whileIdx >= 0 ? bodyStmts.slice(0, whileIdx) : bodyStmts;
    for (const s of fnPre) {
      const targets = s.kind === 'Assignment' ? s.targets
        : s.kind === 'LocalDeclaration' ? s.names.map((n) => ({ kind: 'Name', name: n }))
        : null;
      const exprs = (s.kind === 'Assignment' || s.kind === 'LocalDeclaration')
        ? s.expressions : null;
      if (!targets || !exprs) continue;
      for (let t = 0; t < targets.length && t < exprs.length; t++) {
        const e = unparen(exprs[t]);
        if (e.kind === 'Index' && isName(e.base, P)) {
          const key = numVal(e.index);
          if (key !== null && key >= 1024) {
            if (isName(targets[t], code)) fieldKeys.code = key;
            else if (isName(targets[t])) { K = nameOf(targets[t]); fieldKeys.constants = key; }
          }
        }
      }
    }
    if (K && fieldKeys.code !== undefined) {
      Object.assign(roles, { P, U, F, R, V, st, base, K });
      rolesSource = 'loop-params+prologue';
    }
  }

  // جلب b/c/d من بدايات الـhandlers: X = I[slot] بترتيب b,c,d دائمًا.
  const fetchByPos = [[], [], []]; // pos -> [{var,slot}]
  const cores = new Map();
  for (const leaf of dispatch.leaves) {
    const stmts = [...leaf.body.statements];
    const fetches = [];
    while (stmts.length) {
      const a1 = assign1(stmts[0]);
      if (a1 && isName(a1[0]) && unparen(a1[1]).kind === 'Index'
          && isName(unparen(a1[1]).base, I)
          && numVal(unparen(a1[1]).index) >= 2 && numVal(unparen(a1[1]).index) <= 5) {
        fetches.push({ var: nameOf(a1[0]), slot: numVal(unparen(a1[1]).index) });
        stmts.shift();
      } else break;
    }
    fetches.forEach((f, pos) => { if (pos < 3) fetchByPos[pos].push(f); });
    cores.set(leaf.id, { fetches, core: stmts });
  }
  const argSlots = { a: slotA };
  ['b', 'c', 'd'].forEach((name, pos) => {
    const list = fetchByPos[pos];
    if (!list.length) return;
    const varCount = {};
    const slotCount = {};
    for (const f of list) {
      varCount[f.var] = (varCount[f.var] || 0) + 1;
      slotCount[f.slot] = (slotCount[f.slot] || 0) + 1;
    }
    roles[name] = Object.keys(varCount).sort((x, y) => varCount[y] - varCount[x])[0];
    argSlots[name] = Number(Object.keys(slotCount).sort((x, y) => slotCount[y] - slotCount[x])[0]);
  });

  // مسار احتياطي إن لم تتحقق البارامترات: استنتاج R/K/U/V/F/st/base من الأجسام.
  if (!roles.R) {
    const allCore = [...cores.values()].flatMap((x) => x.core);
    const countIdxBase = (pred) => {
      const m = {};
      walk(allCore, (n) => {
        if (n.kind === 'Index' && isName(n.base) && pred(n)) {
          m[nameOf(n.base)] = (m[nameOf(n.base)] || 0) + 1;
        }
      });
      return Object.keys(m).sort((x, y) => m[y] - m[x])[0] || null;
    };
    roles.R = countIdxBase((n) => isName(n.index, roles.a));
    roles.K = countIdxBase((n) => isName(n.index, roles.b) && nameOf(n.base) !== roles.R);
    for (const s of allCore) {
      const a1 = assign1(s);
      if (!a1) continue;
      // U[a][1] = R[b]
      const t = unparen(a1[0]);
      if (t.kind === 'Index' && numVal(t.index) === 1
          && unparen(t.base).kind === 'Index' && isName(unparen(t.base).index, roles.a)
          && nameOf(unparen(t.base).base) !== roles.R
          && isRegIdx(a1[1], roles.R, roles.b)) roles.U = nameOf(unparen(t.base).base);
      // R[a] = V
      if (isRegIdx(a1[0], roles.R, roles.a) && isName(a1[1])
          && ![roles.R, roles.K, roles.U].includes(nameOf(a1[1]))) roles.V = nameOf(a1[1]);
      // F[1] = nil ضمن cleanup يتبعه st[..] = base — يُستنتج لاحقًا عند الحاجة
    }
    // F/st/base من نمط cleanup: X[1]=nil;X[2]=nil;X[3]=nil;Y[..]=Z
    outer: for (const { core } of cores.values()) {
      for (let i = 0; i + 3 < core.length; i++) {
        const seq = core.slice(i, i + 4).map(assign1);
        if (seq.every(Boolean) && isNil(seq[0][1]) && isNil(seq[1][1]) && isNil(seq[2][1])
            && unparen(seq[0][0]).kind === 'Index' && numVal(unparen(seq[0][0]).index) === 1
            && unparen(seq[3][0]).kind === 'Index' && isName(seq[3][1])) {
          roles.F = nameOf(unparen(seq[0][0]).base);
          roles.st = nameOf(unparen(seq[3][0]).base);
          roles.base = nameOf(seq[3][1]);
          break outer;
        }
      }
    }
  }

  return { roles, argSlots, fieldKeys, cores, lineBase, rolesSource, fnNode, whileNode };
}

/* ---------- مطابقة قوالب الـhandlers ---------- */
function makeClassifier(roles, ctx) {
  const { R, K, U, F, V, st, base, P, pc, a, b, c, d } = roles;
  const Ra = (n) => isRegIdx(n, R, a);
  const Rb = (n) => isRegIdx(n, R, b);
  const Rc = (n) => isRegIdx(n, R, c);
  const Rd = (n) => isRegIdx(n, R, d);

  // if nativeGetfenv and not F[1] then F[1] = nativeGetfenv(F[2]) end
  function isEnvGuard(stmt) {
    if (!stmt || stmt.kind !== 'If' || stmt.elseIfs.length || stmt.elseBody) return false;
    const cond = unparen(stmt.condition);
    if (!cond || cond.kind !== 'Binary' || cond.operator !== 'and' || !isName(cond.lhs)) {
      return false;
    }
    const rhs = unparen(cond.rhs);
    if (!rhs || rhs.kind !== 'Unary' || rhs.operator !== 'not'
        || !isIdxNum(rhs.argument, F, 1)) return false;
    const body = stmt.body.statements;
    if (body.length !== 1) return false;
    const a1 = assign1(body[0]);
    if (!a1 || !isIdxNum(a1[0], F, 1)) return false;
    const call = unparen(a1[1]);
    return call.kind === 'Call' && isName(call.base, nameOf(cond.lhs))
      && call.args.length === 1 && isIdxNum(call.args[0], F, 2);
  }
  // F[1]=nil; F[2]=nil; F[3]=nil; st.n = base  (مفتاح n سلسلة مرفوعة/حرفية)
  function isCleanup(core, i) {
    if (i + 3 >= core.length + 1 || i + 4 > core.length) return false;
    const seq = core.slice(i, i + 4).map(assign1);
    if (!seq.every(Boolean)) return false;
    return isIdxNum(seq[0][0], F, 1) && isNil(seq[0][1])
      && isIdxNum(seq[1][0], F, 2) && isNil(seq[1][1])
      && isIdxNum(seq[2][0], F, 3) && isNil(seq[2][1])
      && unparen(seq[3][0]).kind === 'Index' && isName(unparen(seq[3][0]).base, st)
      && isName(seq[3][1], base);
  }
  // عدّ مرات ظهور نمط داخل الجسم
  function findAll(core, pred) {
    const out = [];
    walk(core, (n) => { if (pred(n)) out.push(n); });
    return out;
  }
  // أكبر أرية استدعاء x(R[op[1]], R[op[2]], ...) — لتمييز CALLn/TAILCALLn
  function invokeArity(core, fnVar, opVar) {
    let best = -1;
    walk(core, (n) => {
      if (n.kind !== 'Call' || !isName(n.base, fnVar)) return;
      const ok = n.args.every((arg, i) => {
        const e = unparen(arg);
        return e.kind === 'Index' && isName(e.base, R)
          && unparen(e.index).kind === 'Index'
          && isName(unparen(e.index).base, opVar)
          && numVal(unparen(e.index).index) === i + 1;
      });
      if (ok) best = Math.max(best, n.args.length);
    });
    return best;
  }

  const BINOPS = {
    '+': 'ADD', '-': 'SUB', '*': 'MUL', '/': 'DIV', '//': 'IDIV', '%': 'MOD',
    '^': 'POW', '..': 'CONCAT', '<': 'LT', '<=': 'LE', '>': 'GT', '>=': 'GE',
    '==': 'EQ', '~=': 'NE',
  };

  // يعيد اسمًا دلاليًا أو {ambiguous:[...]} أو null
  return function classify(core, fetches) {
    const fetchVars = fetches.map((f) => f.var);
    const hasB = fetchVars.includes(b);
    const hasC = fetchVars.includes(c);
    const hasD = fetchVars.includes(d);
    const s0 = core[0];
    const a0 = s0 && assign1(s0);

    /* --- عائلات كبيرة أولًا --- */
    // ARGS: x={[countKey]=0}; for _,y in ipairs(b) do..end; if c~=0..end; R[a]=x
    if (a0 && isName(a0[0]) && unparen(a0[1]).kind === 'Table'
        && core.some((s) => s.kind === 'GenericFor')
        && core.length >= 3) {
      const last = assign1(core[core.length - 1]);
      const tbl = unparen(a0[1]);
      const keyEntry = tbl.entries.find((e) => e.type === 'key' && numVal(e.key) !== null
        && numVal(e.key) <= -1024 && numVal(e.value) === 0);
      if (keyEntry && last && Ra(last[0]) && isName(last[1], nameOf(a0[0]))) {
        ctx.countKeyCandidates.push(numVal(keyEntry.key));
        return 'ARGS';
      }
    }
    // EXPAND: if type(c)=="table" then for..R[a][b+y-1]=R[c[y]] else x=R[c]; for..x[countKey]
    if (s0 && s0.kind === 'If' && s0.elseBody) {
      const cond = unparen(s0.condition);
      if (cond.kind === 'Binary' && cond.operator === '=='
          && unparen(cond.lhs).kind === 'Call'
          && unparen(cond.lhs).args.length === 1
          && isName(unparen(cond.lhs).args[0], c)) {
        let ok = false;
        walk(s0, (n) => {
          const a1 = n.kind === 'Assignment' ? assign1(n) : null;
          if (a1 && unparen(a1[0]).kind === 'Index'
              && isRegIdx(unparen(a1[0]).base, R, a)) ok = true;
          if (n.kind === 'Index') {
            const kv = numVal(n.index);
            if (kv !== null && kv <= -1024) ctx.countKeyCandidates.push(kv);
          }
        });
        if (ok) return 'EXPAND';
      }
    }
    // CLOSURE: x=(P[children] or {})[b]; local __c=x[captures]; y={}; if __c..; guard; R[a]=make(x,y,F[1])
    if (a0 && isName(a0[0])) {
      const e = unparen(a0[1]);
      if (e.kind === 'Index' && isName(e.index, b)
          && unparen(e.base).kind === 'Binary' && unparen(e.base).operator === 'or'
          && unparen(unparen(e.base).lhs).kind === 'Index'
          && isName(unparen(unparen(e.base).lhs).base, P)) {
        const childKey = numVal(unparen(unparen(e.base).lhs).index);
        if (childKey !== null && childKey >= 1024) ctx.fieldKeys.children = childKey;
        // local __c = x[captures]
        const loc = core.find((s) => s.kind === 'LocalDeclaration'
          && s.expressions.length === 1
          && unparen(s.expressions[0]).kind === 'Index'
          && isName(unparen(s.expressions[0]).base, nameOf(a0[0])));
        if (loc) {
          const capKey = numVal(unparen(loc.expressions[0]).index);
          if (capKey !== null && capKey >= 1024) ctx.fieldKeys.captures = capKey;
        }
        const last = assign1(core[core.length - 1]);
        if (last && Ra(last[0]) && unparen(last[1]).kind === 'Call'
            && unparen(last[1]).args.length === 3
            && isIdxNum(unparen(last[1]).args[2], F, 1)) return 'CLOSURE';
      }
    }
    // GLOBALV: guard; x=F[1][K[b]]; if/elseif x==native.. (8 فروع); R[a]=x
    if (isEnvGuard(s0) && core.length === 4) {
      const a1 = assign1(core[1]);
      const last = assign1(core[3]);
      if (a1 && isName(a1[0]) && unparen(a1[1]).kind === 'Index'
          && isIdxNum(unparen(a1[1]).base, F, 1)
          && isRegIdx(unparen(a1[1]).index, K, b)
          && core[2].kind === 'If' && core[2].elseIfs.length >= 4
          && last && Ra(last[0]) && isName(last[1], nameOf(a1[0]))) return 'GLOBALV';
    }
    // GLOBAL: guard; R[a]=nil; R[a]=F[1][K[b]]
    if (isEnvGuard(s0) && core.length === 3) {
      const a1 = assign1(core[1]);
      const a2 = assign1(core[2]);
      if (a1 && Ra(a1[0]) && isNil(a1[1]) && a2 && Ra(a2[0])
          && unparen(a2[1]).kind === 'Index' && isIdxNum(unparen(a2[1]).base, F, 1)
          && isRegIdx(unparen(a2[1]).index, K, b)) return 'GLOBAL';
    }
    // SETGLOBAL: guard; F[1][K[a]]=R[b]
    if (isEnvGuard(s0) && core.length === 2) {
      const a1 = assign1(core[1]);
      if (a1 && unparen(a1[0]).kind === 'Index' && isIdxNum(unparen(a1[0]).base, F, 1)
          && isRegIdx(unparen(a1[0]).index, K, a) && Rb(a1[1])) return 'SETGLOBAL';
    }
    // ITERCHECK: x=R[a]; y=type(x); if y==.. or y==.. or y==.. then error(..,2) end
    if (core.length === 3 && a0 && isName(a0[0]) && Ra(a0[1])) {
      const a1 = assign1(core[1]);
      if (a1 && isName(a1[0]) && unparen(a1[1]).kind === 'Call'
          && unparen(a1[1]).args.length === 1
          && isName(unparen(a1[1]).args[0], nameOf(a0[0]))
          && core[2].kind === 'If') {
        const cond = unparen(core[2].condition);
        if (cond.kind === 'Binary' && cond.operator === 'or') return 'ITERCHECK';
      }
    }
    // CHECKMETHOD: x=R[a]; if x==nil then y=R[b]; z=R[c]; if type(y)==.. or.. then error end end
    if (core.length === 2 && a0 && isName(a0[0]) && Ra(a0[1])
        && core[1].kind === 'If') {
      const cond = unparen(core[1].condition);
      if (cond.kind === 'Binary' && cond.operator === '=='
          && isName(cond.lhs, nameOf(a0[0])) && isNil(cond.rhs)) return 'CHECKMETHOD';
    }
    // FORPREP: ثلاث مرات x=tonumber(R[op]); if x==nil then error(..,0) end; R[op]=x
    if (core.length === 9) {
      let ok = true;
      [a, b, c].forEach((op, i) => {
        const x1 = assign1(core[i * 3]);
        const x3 = assign1(core[i * 3 + 2]);
        if (!x1 || !isName(x1[0]) || unparen(x1[1]).kind !== 'Call'
            || unparen(x1[1]).args.length !== 1
            || !isRegIdx(unparen(x1[1]).args[0], R, op)
            || core[i * 3 + 1].kind !== 'If'
            || !x3 || !isRegIdx(x3[0], R, op) || !isName(x3[1], nameOf(x1[0]))) ok = false;
      });
      if (ok) return 'FORPREP';
    }
    // FORCHECK: if R[d]~=R[d] then R[a]=false elseif R[d]>0 then R[a]=R[b]<=R[c] else R[a]=R[b]>=R[c] end
    if (core.length === 1 && s0.kind === 'If' && s0.elseIfs.length === 1 && s0.elseBody) {
      const cond = unparen(s0.condition);
      if (cond.kind === 'Binary' && cond.operator === '~=' && Rd(cond.lhs) && Rd(cond.rhs)) {
        return 'FORCHECK';
      }
    }
    // FORNEXT: if c==0 then x=R[a]+1; R[a]=x; if x<=R[b] then pc=d end else ... end
    if (core.length === 1 && s0.kind === 'If' && s0.elseBody) {
      const cond = unparen(s0.condition);
      if (cond.kind === 'Binary' && cond.operator === '=='
          && isName(cond.lhs, c) && numVal(cond.rhs) === 0) {
        let ok = false;
        walk(s0.body, (n) => {
          const a1 = n.kind === 'Assignment' ? assign1(n) : null;
          if (a1 && isName(a1[0], pc) && isName(a1[1], d)) ok = true;
        });
        if (ok) return 'FORNEXT';
      }
    }
    // ITERNEXT: x=R[a];y=R[b];z=R[c]; local __v1,__v2; if..else __v1,__v2=x(y,z) end;
    //           if __v1==nil then pc=d[1] else R[c]=__v1; .. pc=d[4] end
    if (core.length >= 5 && a0 && isName(a0[0]) && Ra(a0[1])) {
      const hasPcD1 = findAll(core, (n) => {
        const a1 = n.kind === 'Assignment' ? assign1(n) : null;
        return a1 && isName(a1[0], pc) && isIdxNum(a1[1], d, 1);
      }).length > 0;
      const a1 = assign1(core[1]);
      const a2 = assign1(core[2]);
      if (hasPcD1 && a1 && Rb(a1[1]) && a2 && Rc(a2[1])) return 'ITERNEXT';
    }
    // CALL / TAILCALL العامّان: x,y = R[b],R[c]  أو  x,y = R[a],R[b]
    if (s0 && s0.kind === 'Assignment' && s0.targets.length === 2
        && s0.expressions.length === 2 && s0.targets.every((t) => isName(t))) {
      if (Rb(s0.expressions[0]) && Rc(s0.expressions[1])) return 'CALL';
      if (Ra(s0.expressions[0]) && Rb(s0.expressions[1])) return 'TAILCALL';
    }
    // CALLn: x=R[b]; if a~=0 then R[a]=nil end; if intercept..else invoke x(R[c[i]]..)
    if (a0 && isName(a0[0]) && Rb(a0[1]) && core.length >= 3
        && core[1].kind === 'If') {
      const cond = unparen(core[1].condition);
      if (cond.kind === 'Binary' && cond.operator === '~='
          && isName(cond.lhs, a) && numVal(cond.rhs) === 0) {
        const arity = hasC ? invokeArity(core, nameOf(a0[0]), c) : 0;
        if (arity >= 0 && arity <= 3 && (hasC || arity === 0)) {
          return 'CALL' + arity;
        }
      }
    }
    // TAILCALLn: x=R[a]; if intercept..end; if x==F[2] then bindParams(P,R[b[i]]..); R,V=..; pc=1 else..end
    if (a0 && isName(a0[0]) && Ra(a0[1]) && core.length >= 3) {
      const xVar = nameOf(a0[0]);
      const hasSelf = findAll(core, (n) => {
        if (n.kind !== 'If') return false;
        const cond = unparen(n.condition);
        return cond.kind === 'Binary' && cond.operator === '=='
          && isName(cond.lhs, xVar) && isIdxNum(cond.rhs, F, 2);
      }).length > 0;
      if (hasSelf) {
        const arity = hasB ? invokeArity(core, xVar, b) : 0;
        // bindParams(P, ...) قد يحمل الأرية حتى لو غاب invoke بنفس النمط
        let bindArity = -1;
        walk(core, (n) => {
          if (n.kind === 'Call' && n.args.length >= 1 && isName(n.args[0], P)) {
            const rest = n.args.slice(1);
            if (rest.every((arg, i) => {
              const e = unparen(arg);
              return e.kind === 'Index' && isName(e.base, R)
                && unparen(e.index).kind === 'Index'
                && isName(unparen(e.index).base, b)
                && numVal(unparen(e.index).index) === i + 1;
            })) bindArity = Math.max(bindArity, rest.length);
          }
        });
        const n = Math.max(arity, bindArity, hasB ? 0 : 0);
        if (n >= 0 && n <= 3) return 'TAILCALL' + n;
      }
    }
    // RETURN العام: x=R[a]; cleanup; return unpack(x,1,x[countKey])
    if (core.length === 6 && a0 && isName(a0[0]) && Ra(a0[1])
        && isCleanup(core, 1) && core[5].kind === 'Return'
        && core[5].expressions.length === 1
        && unparen(core[5].expressions[0]).kind === 'Call') {
      const call = unparen(core[5].expressions[0]);
      if (call.args.length === 3 && isName(call.args[0], nameOf(a0[0]))
          && numVal(call.args[1]) === 1) {
        const kv = unparen(call.args[2]).kind === 'Index'
          ? numVal(unparen(call.args[2]).index) : null;
        if (kv !== null && kv <= -1024) ctx.countKeyCandidates.push(kv);
        return 'RETURN';
      }
    }
    // RETURN0..3: cleanup; return [R[a][,R[b][,R[c]]]]
    if (core.length === 5 && isCleanup(core, 0) && core[4].kind === 'Return') {
      const exprs = core[4].expressions;
      const expect = [null, [a], [a, b], [a, b, c]][exprs.length];
      if (expect && exprs.every((e, i) => isRegIdx(e, R, expect[i]))) {
        return 'RETURN' + exprs.length;
      }
      if (exprs.length === 0) return 'RETURN0';
    }
    // GETTABLE: if a~=b and a~=c then R[a]=nil end; R[a]=R[b][R[c]]
    if (core.length === 2 && s0.kind === 'If') {
      const a1 = assign1(core[1]);
      if (a1 && Ra(a1[0]) && unparen(a1[1]).kind === 'Index'
          && Rb(unparen(a1[1]).base) && Rc(unparen(a1[1]).index)) return 'GETTABLE';
    }
    // ADDSUB: R[a]=R[b]+R[c]; R[a]=R[a]-R[d]
    if (core.length === 2) {
      const a1 = assign1(core[0]);
      const a2 = assign1(core[1]);
      const e1 = a1 && unparen(a1[1]);
      const e2 = a2 && unparen(a2[1]);
      if (a1 && Ra(a1[0]) && e1.kind === 'Binary' && e1.operator === '+'
          && Rb(e1.lhs) && Rc(e1.rhs)
          && a2 && Ra(a2[0]) && e2.kind === 'Binary' && e2.operator === '-'
          && Ra(e2.lhs) && Rd(e2.rhs)) return 'ADDSUB';
    }
    // CELL: x=R[b]; R[a]=nil; R[a]={x}
    if (core.length === 3 && a0 && isName(a0[0]) && Rb(a0[1])) {
      const a1 = assign1(core[1]);
      const a2 = assign1(core[2]);
      if (a1 && Ra(a1[0]) && isNil(a1[1]) && a2 && Ra(a2[0])
          && unparen(a2[1]).kind === 'Table'
          && unparen(a2[1]).entries.length === 1
          && isName(unparen(a2[1]).entries[0].value, nameOf(a0[0]))) return 'CELL';
    }
    // TABLE: R[a]=nil; R[a]={}
    if (core.length === 2) {
      const a1 = assign1(core[0]);
      const a2 = assign1(core[1]);
      if (a1 && Ra(a1[0]) && isNil(a1[1]) && a2 && Ra(a2[0])
          && unparen(a2[1]).kind === 'Table'
          && unparen(a2[1]).entries.length === 0) return 'TABLE';
    }
    // JFALSE/JTRUE: x=R[a]; R[a]=nil; if [not] x then pc=b end
    if (core.length === 3 && a0 && isName(a0[0]) && Ra(a0[1])
        && core[2].kind === 'If' && !core[2].elseBody && !core[2].elseIfs.length) {
      const a1 = assign1(core[1]);
      const cond = unparen(core[2].condition);
      const inner = assign1(core[2].body.statements[0] || {});
      if (a1 && Ra(a1[0]) && isNil(a1[1]) && inner
          && isName(inner[0], pc) && isName(inner[1], b)) {
        if (isName(cond, nameOf(a0[0]))) return 'JTRUE';
        if (cond.kind === 'Unary' && cond.operator === 'not'
            && isName(cond.argument, nameOf(a0[0]))) return 'JFALSE';
      }
    }
    // CLEARS: for x=1,#a do R[a[x]]=nil end
    if (core.length === 1 && s0.kind === 'NumericFor') {
      const lim = unparen(s0.limit);
      if (numVal(s0.start) === 1 && lim.kind === 'Unary' && lim.operator === '#'
          && isName(lim.argument, a)) {
        const inner = assign1(s0.body.statements[0] || {});
        if (inner && isNil(inner[1]) && unparen(inner[0]).kind === 'Index'
            && isName(unparen(inner[0]).base, R)
            && unparen(unparen(inner[0]).index).kind === 'Index'
            && isName(unparen(unparen(inner[0]).index).base, a)
            && isName(unparen(unparen(inner[0]).index).index, s0.variable)) {
          return 'CLEARS';
        }
      }
    }

    /* --- جمل مفردة بسيطة --- */
    if (core.length === 1 && a0) {
      const [t, e] = a0;
      // JMP: pc=a
      if (isName(t, pc) && isName(e, a)) return 'JMP';
      if (Ra(t)) {
        if (isNil(e)) {
          // NIL/CLEAR متطابقان؛ IDIV-Lua51 يجلب b,c
          if (hasB && hasC) return 'IDIV';
          return { ambiguous: ['NIL', 'CLEAR'] };
        }
        if (isRegIdx(e, K, b)) return 'LOAD';
        if (Rb(e)) return 'MOVE';
        if (isName(e, V)) return 'VARARG';
        // GETCELL R[a]=R[b][1] / GETUP R[a]=U[b][1]
        if (e.kind === 'Index' && numVal(e.index) === 1) {
          if (Rb(e.base)) return 'GETCELL';
          if (isRegIdx(e.base, U, b)) return 'GETUP';
        }
        // TAKE R[a]=R[b][c]
        if (e.kind === 'Index' && Rb(e.base) && isName(e.index, c)) return 'TAKE';
        // GETSORT R[a]=S.sort — قاعدة ومفتاح مجهولان (سلسلة مرفوعة أو حرفية)
        if (e.kind === 'Index' && isName(e.base)
            && ![R, K, U, F].includes(nameOf(e.base))
            && (isName(e.index) || unparen(e.index).kind === 'String')
            && !hasB && !hasC) return 'GETSORT';
        // ثنائي R[a]=R[b] op R[c]
        if (e.kind === 'Binary' && Rb(e.lhs) && Rc(e.rhs) && BINOPS[e.operator]) {
          return BINOPS[e.operator];
        }
        // أحادي
        if (e.kind === 'Unary' && Rb(e.argument)) {
          if (e.operator === 'not') return 'NOT';
          if (e.operator === '-') return 'NEG';
          if (e.operator === '#') return 'LEN';
        }
      }
      // SETCELL R[a][1]=R[b] / SETUP U[a][1]=R[b]
      if (t.kind === 'Index' && numVal(t.index) === 1 && Rb(e)) {
        if (Ra(t.base)) return 'SETCELL';
        if (isRegIdx(t.base, U, a)) return 'SETUP';
      }
      // SETTABLE R[a][R[b]]=R[c]
      if (t.kind === 'Index' && Ra(t.base) && Rb(t.index) && Rc(e)) return 'SETTABLE';
    }
    return null;
  };
}

/* ---------- الدالة الرئيسية ---------- */
function recoverOpcodeMap(source, options) {
  const empty = (stats) => ({
    map: {}, argSlots: null, countKey: null, fieldKeys: {},
    stats: Object.assign({ dispatchFound: false, recovered: 0, total: 64 }, stats),
    unresolved: [],
  });
  // Normalize exactly like extract.js: a UTF-8 BOM (Windows editors /
  // Discord re-saves) or a shebang line must not make opcode recovery
  // fail on a file detection already accepted -- that mismatch used to
  // deliver an error-only file for a perfectly liftable sample.
  let src = Buffer.isBuffer(source) ? source.toString('latin1') : String(source ?? '');
  if (src.charCodeAt(0) === 0xfeff) src = src.slice(1);
  if (src.startsWith('#!')) src = src.replace(/^#![^\n]*/, '');
  let ast;
  try {
    ast = loadParse(options)(src);
  } catch (err) {
    return empty({ parseError: String(err && err.message || err) });
  }
  const machinesUnflattened = unflattenAll(ast);
  const dispatch = findDispatch(ast);
  if (!dispatch) return empty({ machinesUnflattened });
  const identified = identifyRoles(ast, dispatch);
  if (!identified) {
    return empty({
      machinesUnflattened, dispatchFound: true,
      leaves: dispatch.leaves.length, rolesError: 'loop prologue not recognized',
    });
  }
  const { roles, argSlots, fieldKeys, cores, lineBase, rolesSource } = identified;
  if (!roles.R || !roles.b || !roles.c || !roles.d) {
    return empty({
      machinesUnflattened, dispatchFound: true, leaves: dispatch.leaves.length,
      rolesError: 'operand/register roles incomplete', roles,
    });
  }
  const ctx = { countKeyCandidates: [], fieldKeys };
  const classify = makeClassifier(roles, ctx);

  const map = {};
  const fetchesById = {};
  const ambiguous = [];
  const unclassified = [];
  const bySemantic = {};
  for (const leaf of dispatch.leaves) {
    const { fetches, core } = cores.get(leaf.id);
    fetchesById[leaf.id] = fetches.map((f) => f.var === roles.b ? 'b'
      : f.var === roles.c ? 'c' : f.var === roles.d ? 'd' : '?').join('');
    // جمع مرشحي countKey من أي handler (مفاتيح سالبة كبيرة)
    walk(core, (n) => {
      if (n.kind === 'Index') {
        const kv = numVal(n.index);
        if (kv !== null && kv <= -1024) ctx.countKeyCandidates.push(kv);
      }
      if (n.kind === 'Table') {
        for (const e of n.entries) {
          if (e.type === 'key') {
            const kv = numVal(e.key);
            if (kv !== null && kv <= -1024) ctx.countKeyCandidates.push(kv);
          }
        }
      }
    });
    const result = classify(core, fetches);
    if (result && typeof result === 'object' && result.ambiguous) {
      ambiguous.push({ id: leaf.id, candidates: result.ambiguous });
    } else if (typeof result === 'string') {
      map[leaf.id] = result;
      (bySemantic[result] = bySemantic[result] || []).push(leaf.id);
    } else {
      unclassified.push(leaf.id);
    }
  }
  // دلالة مكررة على أكثر من id = خطأ مطابقة؛ تُسحب كلها إلى unresolved
  const duplicates = {};
  for (const [name, ids] of Object.entries(bySemantic)) {
    if (ids.length > 1) {
      duplicates[name] = ids;
      for (const id of ids) delete map[id];
    }
  }
  const unresolved = [];
  for (let id = 1; id <= 64; id++) if (!(id in map)) unresolved.push(id);
  const assigned = new Set(Object.values(map));
  const missingSemantics = SEMANTIC_NAMES.filter((n) => !assigned.has(n));

  // countKey: الأكثر تكرارًا بين المرشحين
  let countKey = null;
  if (ctx.countKeyCandidates.length) {
    const freq = {};
    for (const v of ctx.countKeyCandidates) freq[v] = (freq[v] || 0) + 1;
    countKey = Number(Object.keys(freq).sort((x, y) => freq[y] - freq[x])[0]);
  }
  const slots = [argSlots.a, argSlots.b, argSlots.c, argSlots.d];
  const argSlotsValid = slots.every((s) => s >= 2 && s <= 5)
    && new Set(slots).size === 4;

  return {
    map,
    argSlots,
    countKey,
    fieldKeys,
    stats: {
      dispatchFound: true,
      machinesUnflattened,
      leaves: dispatch.leaves.length,
      recovered: Object.keys(map).length,
      total: 64,
      ambiguous,
      unclassified,
      duplicates,
      missingSemantics,
      argSlotsValid,
      lineBase,
      rolesSource,
      fetches: fetchesById,
      roles,
      badop: dispatch.leaves[0].badop,
    },
    unresolved,
  };
}

module.exports = { recoverOpcodeMap, SEMANTIC_NAMES, _internals: { unflattenAll, findDispatch } };
