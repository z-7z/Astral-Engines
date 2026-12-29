import os
import re
import sys
import threading

def lower(entry_key, order, D, link, prefix, upnames, closure):
    """Luau lines of one function.

    D        the IR module (ir.py, or a front end that re-exports it)
    link     passed to state.key() for successor keys (the front end's loop-stack link)
    prefix   register name prefix for this nesting depth
    upnames  {upvalue index: name} of the function's upvalues
    closure  closure(ClosureExpr, names) -> codegen.FuncE: lifts a child
             function once its captured variables have names

    Returns (lines, params, unlifted block count, unstructured jump count)."""
    import structure as ST
    import codegen as CG
    import loops as LP
    import variables as VR
    import idioms as IDI
    from luasym import ClosureExpr, Pseudo
    entry, blocks = ST.build_cfg(entry_key, order, D, link)
    if not os.environ.get("DEVIRT_NO_MERGE"):
        entry, _ = ST.merge_equivalent(entry, blocks, D)
    entry = ST.thread_empty(entry, blocks)
    LP.recognize(entry, blocks, D)

    entry = ST.thread_empty(entry, blocks)
    CG.simplify_blocks(blocks, D)
    own = set(VR.rename(entry, blocks, prefix, set()).values())
    names = {("up", i): nm for i, nm in (upnames or {}).items()}

    def conv(x):
        return closure(x, names) if isinstance(x, ClosureExpr) else None
    for b in blocks.values():
        for i, s_ in enumerate(b.stmts):
            if isinstance(s_, CG.AssignS):
                s_.values = CG.map_multi(s_.values, conv)
                s_.targets = [t if isinstance(t, (CG.LocalName, Pseudo)) else CG.map_expr(t, conv)
                              for t in s_.targets]
            elif isinstance(s_, (CG.CallS, CG.TempDef, CG.SetListS, CG.ForPrepS)):
                b.stmts[i] = CG.map_stmt(s_, lambda e: CG.map_expr(e, conv), lambda m: CG.map_multi(m, conv))
        if b.kind == "cond":
            b.cond = CG.map_expr(b.cond, conv)
        elif b.kind == "ret" and b.values is not None:
            b.values = CG.map_multi(b.values, conv)

    nerr = sum(1 for b in blocks.values() if b.kind == "error")
    entry, body, sr = ST.structure(entry, blocks, own)
    body = ST.cleanup(body)
    body = IDI.drop_blank_branches(body)
    body = IDI.and_or(body)
    body = IDI.fold_single_use(body)
    body = IDI.while_cond(body)
    body = IDI.strip_trailing_continue(body)
    body = IDI.conditions(body)
    body = IDI.while_cond(body)
    body = IDI.strip_trailing_continue(body)
    body = IDI.loop_vars(body)
    body = IDI.strip_trailing_return(body)
    if getattr(D, "INLINE_CONST_LOCALS", False):
        body = IDI.inline_const_locals(body)
        body = IDI.fold_single_use(body)
    body = VR.declare(body, (), own)
    body = VR.limit_locals(body)
    params = VR.extract_params(body)
    rend = CG.Renderer(names)
    return rend.block(body, ""), params, nerr, sr.fallbacks

def paren_nil_prefix(text):
    """An unresolved upvalue is printed as `nil`; used as a prefix expression
    (`nil.X = v`, `nil[k]`, `nil:M()`) that is not valid Luau and makes the
    later AST passes give up. Write `(nil)` there -- code only, never inside
    strings or comments."""
    out, i, n = [], 0, len(text)
    while i < n:
        c = text[i]
        if c == "-" and text.startswith("--", i):
            m = re.match(r"--\[(=*)\[", text[i:])
            if m:
                end = text.find("]" + m.group(1) + "]", i)
                end = n if end < 0 else end + len(m.group(1)) + 2
            else:
                end = text.find("\n", i)
                end = n if end < 0 else end
            out.append(text[i:end]); i = end; continue
        if c in "\"'":
            j = i + 1
            while j < n and text[j] != c and text[j] != "\n":
                j += 2 if text[j] == "\\" else 1
            out.append(text[i:j + 1]); i = j + 1; continue
        if c == "[":
            m = re.match(r"\[(=*)\[", text[i:])
            if m:
                end = text.find("]" + m.group(1) + "]", i)
                end = n if end < 0 else end + len(m.group(1)) + 2
                out.append(text[i:end]); i = end; continue
        if c == "n" and text.startswith("nil", i) and \
                (i == 0 or not (text[i - 1].isalnum() or text[i - 1] in "_.:)]}")) and \
                re.match(r"nil\s*[.\[:](?![.])", text[i:]) and \
                not (i + 3 < n and (text[i + 3].isalnum() or text[i + 3] == "_")):
            # `(nil)` at a statement start is ambiguous after a call and `;` is not
            # allowed right after then/else/do: name it instead. Reads as what it is
            # and fails the same way at runtime (indexing a nil global).
            out.append("__unresolved_upvalue")
            i += 3; continue
        out.append(c); i += 1
    return "".join(out)

_PURE_CALL = re.compile(
    r"\b(string\.(?:byte|packsize|len|sub)|bit32\.\w+|math\.\w+|"
    r"lshift|rshift|band|bor|bxor)\s*\(")


def _dedupe_and_prune(text):
    """Drop identical local functions and unused pure-arithmetic locals.

    Lifted VM code often repeats a helper verbatim (fn/fn2) and leaves
    dead constant arithmetic behind (``local n = 9205 + 22 - 285``).
    A duplicate definition becomes an alias of the first; a local whose
    name occurs nowhere else and whose initializer is pure arithmetic
    over literals and known pure calls is removed. Anything doubtful
    is kept.
    """
    lines = text.split("\n")
    # --- identical local functions -> alias ---
    seen = {}
    out = []
    reassigned = set()
    # A local function whose name occurs nowhere else in the whole
    # text is dead (creation has no side effect): dropping it is
    # safe whatever its body, and lifted VM code leaves such
    # helpers behind when their only call sites were pruned.
    _word_count = {}
    for _ln in lines:
        for _w in set(re.findall(r"\w+", _ln)):
            _word_count[_w] = _word_count.get(_w, 0) + 1
    assign = re.compile(r"^\t*(\w+)\s*=[^=]")
    i = 0
    hdr = re.compile(r"^(\t*)local function (\w+)\(([^)]*)\)$")
    while i < len(lines):
        m = hdr.match(lines[i])
        if not m:
            am = assign.match(lines[i])
            if am: reassigned.add(am.group(1))
            out.append(lines[i]); i += 1; continue
        indent, name, params = m.groups()
        j = i + 1
        while j < len(lines) and lines[j] != indent + "end":
            j += 1
        if j >= len(lines):
            out.append(lines[i]); i += 1; continue
        body = "\n".join(lines[i + 1:j])
        if _word_count.get(name, 0) <= 1:
            i = j + 1
            continue
        key = (indent, params, body)
        first = seen.get(key)
        # alias only if the first name was not reassigned since definition
        # (tracked incrementally: re-joining `out` per duplicate is quadratic
        # on VM-scaffolding lifts with tens of thousands of lines)
        if first and first not in reassigned:
            out.append("%slocal %s = %s" % (indent, name, first))
        else:
            seen.setdefault(key, name)
            for ln in lines[i:j + 1]:
                am = assign.match(ln)
                if am: reassigned.add(am.group(1))
            out.extend(lines[i:j + 1])
        i = j + 1
    text = "\n".join(out)
    # --- unused pure locals ---
    lines = text.split("\n")
    keep = []
    decl = re.compile(r"^\t*local (\w+) = (.+)$")
    # One pass: lines containing each word, excluding that word's own
    # declaration lines. The per-declaration re-join/regex this replaces was
    # quadratic and hung the lift on large VM-scaffolding outputs.
    word_lines = {}
    for ln in lines:
        dm = decl.match(ln)
        own = dm.group(1) if dm else None
        for w in set(re.findall(r"\w+", ln)):
            if w != own:
                word_lines[w] = word_lines.get(w, 0) + 1
    for idx, line in enumerate(lines):
        m = decl.match(line)
        if m:
            name, expr = m.groups()
            # other declarations of the same name in sibling scopes are
            # not uses; only a value-position occurrence keeps it alive
            if not word_lines.get(name):
                calls = re.findall(r"([A-Za-z_][\w.]*)\s*\(", expr)
                pure_calls = all(
                    _PURE_CALL.match(c + "(") for c in calls)
                if pure_calls and not re.search(r"[:{\[]", expr.replace(
                        "string.byte", "").replace("string.packsize", "")):
                    continue  # dead pure arithmetic
        keep.append(line)
    return "\n".join(keep)


def _flatten_guard_chains(text):
    """Flatten nested guard chains and drop empty else branches.

    Lifted VM code nests each continuation inside
    ``if <cond> then ... end`` followed by a devirt error stub,
    hundreds of levels deep:
    on SixZensED V14.7/13.lua the tabs alone were 68% of the 1.9MB
    output.  ``if cond then BODY end; TERM`` becomes
    ``if not (cond) then error(...) end; BODY; error(...)`` -- the
    stub is kept after the body too, so a body that falls through reaches
    exactly what it reached before.  Empty ``else`` branches (a
    structuring artifact, 496 on that sample) are dropped.  Linear:
    one stack pass matches blocks by renderer indentation.  Runs
    before LONG_NL is restored, so long-string content lines can
    never be mistaken for block structure.
    """
    lines = text.split("\n")

    def depth(line):
        return len(line) - len(line.lstrip("\t"))

    opener = re.compile(r"(?:\bthen|\bdo)$")
    func = re.compile(r"\bfunction\s*[\w.:]*\s*\([^)]*\)$")
    stack = []          # (index, depth, else_index or None)
    match = {}          # opener index -> (end index, else index or None)
    for i, line in enumerate(lines):
        s = line.strip()
        if not s:
            continue
        d = depth(line)
        if s == "end" or s.startswith("until "):
            while stack and stack[-1][1] > d:
                stack.pop()
            if stack and stack[-1][1] == d:
                o = stack.pop()
                match[o[0]] = (i, o[2])
            continue
        if s == "else" or s.startswith("elseif "):
            if stack and stack[-1][1] == d:
                o = stack[-1]
                stack[-1] = (o[0], o[1], i)
            continue
        if opener.search(s) or func.search(s) or s == "repeat":
            stack.append((i, d, None))
    # Only an error() stub may follow the flattened body: return,
    # break and continue must stay the last statement of their block,
    # so a guard copy plus the kept original would not parse.
    terminator = re.compile(r"^error\(")
    flat = {}           # if index -> terminator line index
    skip = set()        # end lines of flattened ifs, empty else lines
    for i, (j, else_i) in match.items():
        if else_i is not None:
            # empty else: else immediately followed by the end
            k = else_i + 1
            while k < j and not lines[k].strip():
                k += 1
            if k == j and lines[else_i].strip() == "else":
                skip.add(else_i)
            continue
        if not re.match(r"^\t*if .+ then$", lines[i]):
            continue
        k = j + 1
        while k < len(lines) and not lines[k].strip():
            k += 1
        # a top-level return/break/continue in the body would stop
        # being the block's last statement once the stub follows it
        body_terminates = any(
            depth(lines[m]) == depth(lines[i]) + 1
            and re.match(r"^(?:return\b|break$|continue$)",
                         lines[m].strip())
            for m in range(i + 1, j))
        if (not body_terminates and k < len(lines)
                and depth(lines[k]) == depth(lines[i])
                and terminator.match(lines[k].strip())):
            flat[i] = k
            skip.add(j)
    if not flat and not skip:
        return text
    out = []
    active = []         # end indices of flattened ancestors
    for i, line in enumerate(lines):
        while active and i > active[-1]:
            active.pop()
        if i in skip:
            continue
        if i in flat:
            cond = re.match(r"^\t*if (.+) then$", line).group(1)
            indent = "\t" * max(0, depth(line) - len(active))
            out.append("%sif not (%s) then" % (indent, cond))
            out.append("%s\t%s" % (indent, lines[flat[i]].strip()))
            out.append("%send" % indent)
            active.append(match[i][0])
            continue
        if line.strip():
            out.append("\t" * max(0, depth(line) - len(active))
                       + line.lstrip("\t"))
        else:
            out.append(line)
    return "\n".join(out)


def _cap_indent(text, cap=16):
    """Cap leading tabs at `cap` levels.

    Past a dozen nesting levels the indentation is pure bulk (the
    13.lua lift nested 170 deep); the structure stays readable from
    the block keywords.  Runs before LONG_NL is restored, so string
    content is never re-indented.
    """
    out = []
    for line in text.split("\n"):
        stripped = line.lstrip("\t")
        d = len(line) - len(stripped)
        out.append("\t" * min(d, cap) + stripped if d > cap else line)
    return "\n".join(out)


def polish(text):
    """Whole-program text passes: local names from use (names.py, unless
    DEVIRT_NO_NAMES), `local function` (localfuncs.py). Each is skipped
    with a warning if it fails."""
    import codegen
    # LONG_NL stays through every text pass so long-string content
    # lines are never mistaken for code; restored at the end.
    text = paren_nil_prefix(text)
    if not os.environ.get("DEVIRT_NO_NAMES"):
        import names
        try:
            text = names.rename_text(text)
        except Exception as ex:
            print("[!] naming pass failed: %s" % ex, file=sys.stderr)
    import localfuncs
    try:
        text = localfuncs.rewrite(text)
    except Exception as ex:
        print("[!] local function pass failed: %s" % ex, file=sys.stderr)
    # Dedupe/prune (same pass archive147/148 run): identical local
    # helpers become aliases, dead helpers and unused pure-arithmetic
    # locals drop. Needs the `local function` form localfuncs just
    # produced, and runs before LONG_NL is restored so long-string
    # content can never be mistaken for definitions.
    try:
        text = _dedupe_and_prune(text)
    except Exception as ex:
        print("[!] dedupe/prune pass failed: %s" % ex, file=sys.stderr)
    try:
        text = _cap_indent(_flatten_guard_chains(text))
    except Exception as ex:
        print("[!] guard-chain flatten failed: %s" % ex, file=sys.stderr)
    return text.replace(codegen.LONG_NL, "\n")

def finish_text(text):
    """Blank lines between blocks (only for the final output, not every round)."""
    import spacing
    return spacing.space(text)

def run_big_stack(fn, *a):
    """Deeply nested scripts need deep recursion: run in a thread with a big stack."""
    sys.setrecursionlimit(200000)
    threading.stack_size(256 * 1024 * 1024 - 4096)
    res = {}

    def target():
        try:
            res["v"] = fn(*a)
        except BaseException as ex:
            res["e"] = ex
    t = threading.Thread(target=target, daemon=True)
    t.start()
    t.join()
    if "e" in res:
        raise res["e"]
    return res.get("v")
