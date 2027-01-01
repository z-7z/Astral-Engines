'use strict';

const { Kind, unparen, isMultiValue } = require('../lua/ast');
const { walk } = require('../lua/walk');
const { isLocalBinding } = require('../lua/scope');
const { TABLES } = require('../util/purity');
const { isAlwaysTrue } = require('../util/flow');

const RETURNS = {
  ipairs: [null, null, { kind: Kind.Number, value: 0 }],
  pairs: [null, null, { kind: Kind.Nil }],
  gmatch: [null],
  gfind: [null],
  lines: [null],
};

const CONTROLS = 3;

function isLibrary(node) {
  if (!node || node.kind !== Kind.Name) return false;
  return !node.binding || !isLocalBinding(node.binding);
}

function libraryIterator(call) {
  if (!call || call.kind !== Kind.Call) return null;
  const base = unparen(call.base);
  if (!base) return null;
  if (isLibrary(base)) return base.name;
  if (base.kind !== Kind.Index) return null;
  const owner = unparen(base.base);
  if (!isLibrary(owner) || !TABLES.has(owner.name)) return null;
  const key = base.index;
  if (!key || key.kind !== Kind.String) return null;
  return key.value;
}

function spells(node, wanted) {
  const inner = unparen(node);
  if (!inner || !wanted || inner.kind !== wanted.kind) return false;
  if (inner.kind !== Kind.Number) return true;
  return inner.value === wanted.value;
}

function headerFits(loop, call, taken) {
  const spelled = loop.expressions || [];
  if (spelled.length < taken) return false;
  if (spelled.length > CONTROLS) return false;
  if (spelled.length === CONTROLS && taken === CONTROLS) return true;
  const returns = RETURNS[libraryIterator(call)];
  if (!returns) return false;
  for (let at = taken; at < CONTROLS; at += 1) {
    const wanted = at < returns.length ? returns[at] : { kind: Kind.Nil };
    if (!wanted) return false;
    if (at < spelled.length) {
      if (!spells(spelled[at], wanted)) return false;
    } else if (wanted.kind !== Kind.Nil) return false;
  }
  return true;
}

function headerOnly(declaration, loop) {
  const bindings = declaration.bindings || [];
  const names = declaration.names || [];
  if (!bindings.length || bindings.length !== names.length) return false;
  const spelled = loop.expressions || [];
  if (spelled.length < bindings.length) return false;
  return bindings.every((binding, at) => {
    if (!binding || !isLocalBinding(binding)) return false;
    if ((binding.writes || []).length) return false;
    const reads = binding.reads || [];
    if (reads.length !== 1) return false;
    return unparen(spelled[at]) === reads[0];
  });
}

function hoistedCall(statement) {
  if (!statement || statement.kind !== Kind.LocalDeclaration) return null;
  const expressions = statement.expressions || [];
  if (expressions.length !== 1) return null;
  const call = unparen(expressions[0]);
  return isMultiValue(call) ? call : null;
}

function foldable(chunk) {
  const plans = [];
  walk(chunk, {
    enter(node) {
      if (node.kind !== Kind.Block) return undefined;
      const statements = node.statements || [];
      statements.forEach((statement, at) => {
        const loop = statements[at + 1];
        if (!loop || loop.kind !== Kind.GenericFor) return;
        const call = hoistedCall(statement);
        if (!call) return;
        if (!headerOnly(statement, loop)) return;
        if (!headerFits(loop, call, (statement.bindings || []).length)) return;
        plans.push({ block: node, declaration: statement, loop, call });
      });
      return undefined;
    },
  });
  return plans;
}

function foldIterators(chunk) {
  const plans = foldable(chunk);
  if (!plans.length) return 0;
  const dropped = new Set();
  for (const plan of plans) {
    plan.loop.expressions = [plan.call];
    dropped.add(plan.declaration);
  }
  for (const plan of plans) {
    plan.block.statements = plan.block.statements.filter((one) => !dropped.has(one));
  }
  return plans.length;
}

function negated(test) {
  if (test && test.kind === Kind.Unary && test.operator === 'not') return test.argument;
  return { kind: Kind.Unary, operator: 'not', argument: test };
}

function breakArm(branch) {
  if ((branch.elseIfs || []).length) return null;
  const lone = (block) => {
    const statements = (block && block.statements) || [];
    return statements.length === 1 && statements[0].kind === Kind.Break;
  };
  if (!branch.elseBody) return null;
  if (lone(branch.elseBody) && !lone(branch.body)) {
    return { condition: branch.condition, body: branch.body };
  }
  if (lone(branch.body) && !lone(branch.elseBody)) {
    return { condition: negated(branch.condition), body: branch.elseBody };
  }
  return null;
}

function raiseTest(chunk) {
  let raised = 0;
  walk(chunk, {
    enter(node) {
      if (node.kind !== Kind.While) return undefined;
      if (!isAlwaysTrue(node.condition)) return undefined;
      const statements = (node.body && node.body.statements) || [];
      if (statements.length !== 1 || statements[0].kind !== Kind.If) return undefined;
      const arm = breakArm(statements[0]);
      if (!arm) return undefined;
      node.condition = arm.condition;
      node.body = arm.body;
      raised += 1;
      return undefined;
    },
  });
  return raised;
}

// A declaration that cannot observe or disturb the iterator triple:
// no initializer, a literal, or an empty table. Anything that calls,
// indexes or reads a name could see the triple or mutate the iterated
// table before the fold moves the pairs/ipairs call past it.
function pureDeclaration(statement) {
  if (!statement || statement.kind !== Kind.LocalDeclaration) return false;
  const expressions = statement.expressions || [];
  if (!expressions.length) return true;
  if (expressions.length !== (statement.bindings || []).length) return false;
  return expressions.every((expression) => {
    const inner = unparen(expression);
    if (!inner) return false;
    if ([Kind.Nil, Kind.True, Kind.False, Kind.Number, Kind.String].includes(inner.kind)) return true;
    return inner.kind === Kind.Table && !(inner.entries || []).length;
  });
}

// Fold the lifted iterator form back into a generic for:
//   local iter, state, control = pairs(t)
//   while true do
//     local value
//     control, value = iter(state, control)
//     if control == nil then break end
//     ... body ...
//   end
// becomes `for control, value in pairs(t) do ... end`. Every guard is
// fail-closed: the iterator triple must come from pairs/ipairs/next
// before the loop (only pure local declarations may sit between),
// iter/state/control/value must not be
// written anywhere else, iter/state must not be read in the body, and
// the body must carry no goto/label that could jump across the fold.
function foldWhileIterators(chunk) {
  const plans = [];
  walk(chunk, {
    enter(node) {
      if (node.kind !== Kind.Block) return undefined;
      const statements = node.statements || [];
      statements.forEach((loop, at) => {
        if (!loop || loop.kind !== Kind.While || !isAlwaysTrue(loop.condition)) return;
        // The triple usually sits immediately before the loop, but the
        // lifter often declares the accumulator it will fill (`local
        // data = {}`, `local value`) between the two. Skip back over at
        // most three such pure declarations; anything else in between
        // could observe the triple, so the fold refuses.
        let statement = null;
        for (let back = at - 1; back >= 0 && at - back <= 4; back -= 1) {
          const candidate = statements[back];
          if (candidate && candidate.kind === Kind.LocalDeclaration
            && (candidate.expressions || []).length === 1
            && (candidate.bindings || []).length === 3) {
            statement = candidate;
            break;
          }
          if (!pureDeclaration(candidate)) break;
        }
        if (!statement) return;
        const expressions = statement.expressions || [];
        const bindings = statement.bindings || [];
        if (expressions.length !== 1 || bindings.length !== 3) return;
        const call = unparen(expressions[0]);
        if (!call || call.kind !== Kind.Call) return;
        const callee = libraryIterator(call);
        if (!['pairs', 'ipairs', 'next'].includes(callee)) return;
        const [iterBinding, stateBinding, controlBinding] = bindings;
        if (!bindings.every((binding) => binding && isLocalBinding(binding))) return;
        const body = (loop.body && loop.body.statements) || [];
        let cursor = 0;
        // Optional fresh value local(s) declared inside the loop.
        let valueBindings = [];
        let valueNames = [];
        if (body[cursor] && body[cursor].kind === Kind.LocalDeclaration
          && !(body[cursor].expressions || []).length) {
          valueBindings = body[cursor].bindings || [];
          valueNames = body[cursor].names || [];
          if (!valueBindings.length || valueBindings.length > 2) return;
          cursor += 1;
        }
        const advance = body[cursor];
        if (!advance) return;
        let targets = [];
        let advanceCall = null;
        if (advance.kind === Kind.Assignment && (advance.expressions || []).length === 1) {
          targets = (advance.targets || []).map((target) => unparen(target));
          advanceCall = unparen(advance.expressions[0]);
        } else if (advance.kind === Kind.LocalDeclaration
          && (advance.expressions || []).length === 1 && !valueBindings.length) {
          // local key, value = iter(state, control); control = key
          const declared = advance.bindings || [];
          if (declared.length < 1 || declared.length > 2) return;
          advanceCall = unparen(advance.expressions[0]);
          const sync = body[cursor + 1];
          if (!sync || sync.kind !== Kind.Assignment) return;
          const syncTargets = (sync.targets || []).map((target) => unparen(target));
          const syncValues = (sync.expressions || []).map((value) => unparen(value));
          if (syncTargets.length !== 1 || syncValues.length !== 1) return;
          if (!syncTargets[0] || syncTargets[0].binding !== controlBinding) return;
          if (!syncValues[0] || syncValues[0].binding !== declared[0]) return;
          valueBindings = declared.slice(1);
          valueNames = (advance.names || []).slice(1);
          targets = declared.map((binding, index) => ({
            kind: Kind.Name, name: (advance.names || [])[index], binding,
          }));
          cursor += 1; // consume the sync assignment too
        } else return;
        if (!advanceCall || advanceCall.kind !== Kind.Call) return;
        const advanceBase = unparen(advanceCall.base);
        if (!advanceBase || advanceBase.kind !== Kind.Name
          || advanceBase.binding !== iterBinding) return;
        const advanceArgs = (advanceCall.args || []).map((arg) => unparen(arg));
        if (advanceArgs.length !== 2) return;
        if (!advanceArgs[0] || advanceArgs[0].binding !== stateBinding) return;
        if (!advanceArgs[1] || advanceArgs[1].binding !== controlBinding) return;
        if (targets.length !== valueBindings.length + 1) return;
        if (!targets[0] || targets[0].binding !== controlBinding
          && advance.kind === Kind.Assignment) return;
        for (let index = 0; index < valueBindings.length; index += 1) {
          const target = targets[index + 1];
          if (!target || target.binding !== valueBindings[index]) return;
        }
        cursor += 1;
        // Nil test that breaks, optionally with the body in the else arm.
        const test = body[cursor];
        if (!test || test.kind !== Kind.If || (test.elseIfs || []).length) return;
        const condition = unparen(test.condition);
        const nilTest = (side, other) => side && side.kind === Kind.Name
          && side.binding === (advance.kind === Kind.Assignment
            ? controlBinding : targets[0].binding)
          && other && other.kind === Kind.Nil;
        const isNilTest = condition && condition.kind === Kind.Binary
          && condition.operator === '=='
          && (nilTest(unparen(condition.lhs), unparen(condition.rhs))
            || nilTest(unparen(condition.rhs), unparen(condition.lhs)));
        if (!isNilTest) return;
        const breaks = (block) => {
          const inner = (block && block.statements) || [];
          return inner.length === 1 && inner[0].kind === Kind.Break;
        };
        let rest;
        if (breaks(test.body) && !test.elseBody) rest = body.slice(cursor + 1);
        else if (breaks(test.body) && test.elseBody && cursor === body.length - 1) {
          rest = test.elseBody.statements || [];
        } else return;
        // No other writes to the four bindings, no iter/state reads in
        // the body, no goto/label crossing the fold.
        const guarded = new Set([iterBinding, stateBinding, controlBinding,
          ...valueBindings]);
        for (const binding of guarded) {
          // Exactly the one advance/sync write; any body write to the
          // control or value would change the next iteration if folded.
          if ((binding.writes || []).length > 1) return;
        }
        // The triple must not be observed after the loop either: folding
        // removes its declaration, so any outside read/write would break.
        const inside = new Set();
        walk(loop, { enter(inner) { inside.add(inner); return undefined; } });
        walk(statement, { enter(inner) { inside.add(inner); return undefined; } });
        for (const binding of guarded) {
          for (const use of [...(binding.reads || []), ...(binding.writes || [])]) {
            if (!inside.has(use)) return;
          }
        }
        let unsafe = false;
        const restBlock = { kind: Kind.Block, statements: rest };
        walk(restBlock, {
          enter(inner) {
            if (inner.kind === Kind.Goto || inner.kind === Kind.Label) unsafe = true;
            if (inner.kind === Kind.Name && inner.binding
              && (inner.binding === iterBinding || inner.binding === stateBinding)) {
              unsafe = true;
            }
            return undefined;
          },
        });
        if (unsafe) return;
        const keyName = advance.kind === Kind.Assignment
          ? (statement.names || [])[2] : targets[0].name;
        plans.push({
          block: node, declaration: statement, loop, call,
          variables: [keyName, ...valueNames], rest,
        });
      });
      return undefined;
    },
  });
  if (!plans.length) return 0;
  const dropped = new Set();
  for (const plan of plans) {
    plan.loop.kind = Kind.GenericFor;
    plan.loop.variables = plan.variables;
    plan.loop.expressions = [plan.call];
    plan.loop.body = { kind: Kind.Block, statements: plan.rest };
    delete plan.loop.condition;
    dropped.add(plan.declaration);
  }
  for (const plan of plans) {
    plan.block.statements = plan.block.statements.filter((one) => !dropped.has(one));
  }
  return plans.length;
}

module.exports = { foldIterators, foldWhileIterators, negated, raiseTest };
