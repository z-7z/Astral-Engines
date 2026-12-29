#!/usr/bin/env python3
"""Regression tests for symbolic-bound numeric for in v15 core/luasym.py.

Handler loops whose trip count is a multret/vararg tail length cannot be
unrolled; the interpreter must apply their proven range effect (packed-list
slice copy / nil clear / register-file spill or clear / counter final
value) instead of raising Unsupported and leaving the block unlifted, and
must still reject every unproven shape without mutating state (no silent
plumbing skip: unproven stays Unsupported, as before).

Run: python3 tests/test_symbolic_numeric_for.py
"""
import importlib.util
import os
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
spec = importlib.util.spec_from_file_location(
    "luasym_v15", os.path.join(ROOT, "core", "luasym.py"))
S = importlib.util.module_from_spec(spec)
spec.loader.exec_module(S)


def local(name):
    return {"type": "AstExprLocal", "local": {"name": name, "location": name}}


def number(n):
    return {"type": "AstExprConstantNumber", "value": n}


def binary(op, left, right):
    return {"type": "AstExprBinary", "op": op, "left": left, "right": right}


def index(base, key):
    return {"type": "AstExprIndexExpr", "expr": local(base), "index": key}


def store(target, value):
    return {"type": "AstStatAssign", "vars": [target], "values": [value]}


def for_loop(start, end, body, step=None):
    node = {"type": "AstStatFor", "var": {"name": "i", "location": "i"},
            "from": start, "to": end, "body": {"body": body}}
    if step is not None:
        node["step"] = step
    return node


class FakeLifter:
    def __init__(self, special=None):
        self.special = special or {}
        self.out = []
        self.need_jreg = []

    def special_get(self, sp, it):
        return S.Pseudo(sp[1], 0) if sp[0] == "pseudo" else None

    def special_set(self, sp, value, it):
        self.out.append((sp, value))

    def is_dispatch(self, node):
        return False

    def _need_jreg(self, *xs):
        self.need_jreg.append(xs)

    def regfile_range_effect(self, kind, d0, proven, exact, span):
        self.out.append((kind, d0, proven, exact,
                         None if span is None else
                         (list(span.items), span.tail)))

    def check_decision(self, cond):
        pass

    def sym_binop(self, op, a, b):
        wrap = lambda x: S.Const(x) if isinstance(
            x, (int, float, bool, bytes)) or x is None else x
        return S.Bin(op, wrap(a), wrap(b))

    def sym_unop(self, op, a):
        return S.Un(op, a)

    def index(self, obj, key, it):
        if isinstance(obj, S.SymList) and type(key) is int and key >= 1:
            if key <= len(obj.items):
                return obj.items[key - 1]
            return obj.tail.at(key - len(obj.items)) if obj.tail else None
        raise S.Unsupported("index in test lifter")

    def newindex(self, obj, key, value, it):
        raise S.Unsupported("newindex in test lifter")


class SymbolicNumericForTests(unittest.TestCase):
    def run_loop(self, node, values, lifter=None):
        lifter = lifter or FakeLifter()
        scope = S.Scope()
        scope.vars.update(values)
        S.Interp(lifter).exec_stmt(node, scope)
        return scope, lifter

    def assert_rejected(self, node, values):
        lists = {k: (list(v.items), v.tail, dict(v.extra))
                 for k, v in values.items() if isinstance(v, S.SymList)}
        scalars = {k: v for k, v in values.items()
                   if not isinstance(v, S.SymList)}
        lifter = FakeLifter()
        scope = S.Scope()
        scope.vars.update(values)
        with self.assertRaises(S.Unsupported):
            S.Interp(lifter).exec_stmt(node, scope)
        for k, (items, tail, extra) in lists.items():
            self.assertEqual(values[k].items, items)
            self.assertIs(values[k].tail, tail)
            self.assertEqual(values[k].extra, extra)
        for k, v in scalars.items():
            self.assertIs(scope.vars[k], v)
        self.assertEqual(lifter.out, [])

    def test_packed_copy_splice(self):
        # for i=1,src.n do dst[i]=src[i] end  (src = {10} + vararg tail)
        src = S.SymList([S.Const(10)], S.VarargTail(1), nkey=b"n")
        dst = S.SymList([])
        node = for_loop(number(1), index("src", {"type": "AstExprConstantString",
                                                 "value": "n"}),
                        [store(index("dst", local("i")),
                               index("src", local("i")))])
        # bound via local holding the count expr instead of a table read:
        node = for_loop(number(1), local("n"),
                        [store(index("dst", local("i")),
                               index("src", local("i")))])
        self.run_loop(node, {"src": src, "dst": dst, "n": src.count_expr()})
        self.assertEqual([x.v for x in dst.items], [10])
        self.assertIsInstance(dst.tail, S.VarargTail)
        self.assertEqual(dst.tail.start, 1)

    def test_nil_clear_tail(self):
        dst = S.SymList([S.Const(1), S.Const(2)], S.VarargTail(1))
        node = for_loop(number(2), local("n"),
                        [store(index("dst", local("i")),
                               {"type": "AstExprConstantNil"})])
        # count = tail+1 trips from 2: clears dst[2..] incl. tail
        self.run_loop(node, {"dst": dst,
                             "n": S.Bin("Add", S.TailCount(dst.tail), 2)})
        self.assertEqual([x.v for x in dst.items], [1])
        self.assertIsNone(dst.tail)

    def test_counter_only(self):
        tail = S.VarargTail(1)
        node = for_loop(number(1), local("n"),
                        [{"type": "AstStatCompoundAssign", "op": "Add",
                          "var": local("c"), "value": number(1)}])
        scope, _ = self.run_loop(node, {"c": 5, "n": S.TailCount(tail)})
        final = scope.vars["c"]
        self.assertIsInstance(final, S.Bin)  # 5 + (n - 1 + 1), symbolic

    def test_symbolic_start_atoms_cancel(self):
        # start = t.n - count + 1 style: bound atom cancels in trip count
        # and in first write position (i - s + 1)
        src = S.SymList([S.Const(10)], S.VarargTail(1))
        dst = S.SymList([])
        bound = S.Index(S.Reg(7), S.Const(b"n"))
        start = S.Bin("Sub", bound, S.TailCount(src.tail))
        rel = binary("Add", binary("Sub", local("i"), local("s")), number(1))
        node = for_loop(local("s"), local("e"),
                        [store(index("dst", rel), index("src", rel))])
        self.run_loop(node, {"src": src, "dst": dst, "s": start, "e": bound})
        self.assertEqual([x.v for x in dst.items], [10])
        self.assertIsInstance(dst.tail, S.VarargTail)

    def test_step_two_negated_index(self):
        # for i=2*count,1,-2 do dst[-i/2 ... ] -- use counter compensation:
        # simpler proven shape: step 2, index slope via counter += 1
        src = S.SymList([S.Const(10)], S.VarargTail(1))
        dst = S.SymList([])
        # trips = (end-1)/2+1 = tail+1 = src suffix length
        end = S.Bin("Add", S.Bin("Mul", 2, S.TailCount(src.tail)), 1)
        body = [store(index("dst", local("c")), index("src", local("c"))),
                {"type": "AstStatCompoundAssign", "op": "Add",
                 "var": local("c"), "value": number(1)}]
        node = for_loop(number(1), local("n"), body, step=number(2))
        scope, _ = self.run_loop(node, {"src": src, "dst": dst, "c": 1,
                                        "n": end})
        self.assertEqual([x.v for x in dst.items], [10])
        self.assertIsInstance(dst.tail, S.VarargTail)

    def test_regfile_copy_and_clear_hook(self):
        src = S.SymList([S.Const(10), S.Const(20)], S.VarargTail(1))
        node = for_loop(number(3), local("n"),
                        [store(index("z", local("i")),
                               index("src", binary("Sub", local("i"),
                                                   number(2))))])
        _, lifter = self.run_loop(
            node, {"z": S.RegFile(), "src": src,
                   "n": S.Bin("Add", S.TailCount(src.tail), 4)})
        self.assertEqual(len(lifter.out), 1)
        kind, d0, proven, exact, span = lifter.out[0]
        self.assertEqual((kind, d0, proven, exact), ("copy", 3, 2, None))
        self.assertEqual([x.v for x in span[0]], [10, 20])
        self.assertIsInstance(span[1], S.VarargTail)

        node = for_loop(number(3), local("n"),
                        [store(index("z", local("i")),
                               {"type": "AstExprConstantNil"})])
        _, lifter = self.run_loop(
            node, {"z": S.RegFile(),
                   "n": S.Bin("Add", S.TailCount(S.VarargTail(1)), 2)})
        self.assertEqual(lifter.out, [("clear", 3, 0, None, None)])

    def test_unproven_sign_rejected_unmutated(self):
        dst = S.SymList([S.Const(1)])
        node = for_loop(number(1), local("n"),
                        [store(index("dst", local("i")),
                               {"type": "AstExprConstantNil"})])
        self.assert_rejected(node, {"dst": dst, "n": S.Reg(3)})

    def test_copy_not_src_suffix_rejected(self):
        src = S.SymList([S.Const(10)], S.VarargTail(1))
        dst = S.SymList([])
        node = for_loop(number(1), local("n"),
                        [store(index("dst", local("i")),
                               index("src", local("i")))])
        # one trip too many: count != src suffix length
        self.assert_rejected(
            node, {"src": src, "dst": dst,
                   "n": S.Bin("Add", S.TailCount(src.tail), 2)})

    def test_body_shape_rejected(self):
        dst = S.SymList([])
        node = for_loop(number(1), local("n"),
                        [store(index("dst", local("i")),
                               {"type": "AstExprConstantNil"}),
                         store(index("dst", local("i")),
                               {"type": "AstExprConstantNil"}),
                         store(index("dst", local("i")),
                               {"type": "AstExprConstantNil"})])
        self.assert_rejected(
            node, {"dst": dst, "n": S.TailCount(S.VarargTail(1))})

    def test_concrete_loop_unchanged(self):
        dst = S.SymList([S.Const(1), S.Const(2), S.Const(3)])
        # concrete bounds still unroll through the normal path; the store
        # goes through lifter.newindex which rejects here, proving the
        # symbolic path did not swallow a concrete loop
        node = for_loop(number(1), number(3),
                        [store(index("dst", local("i")),
                               {"type": "AstExprConstantNil"})])
        with self.assertRaises(S.Unsupported):
            self.run_loop(node, {"dst": dst})


if __name__ == "__main__":
    unittest.main()
