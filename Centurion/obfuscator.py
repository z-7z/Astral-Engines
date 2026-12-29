r"""Dependency-free Luau source transformer and synthetic Centurion test packer.

The generic transform preserves Luau string
values, removes ordinary comments, keeps compiler directives, and renames only
unambiguous top-level locals. ``obfuscate_centurion`` wraps this transform in
a marked test format using the v6 ``c3`` shape recognized by centurion.py.
That derived profile is not an authentic Centurion encoder. Uncertain local
bindings are left unchanged.

Two synthetic profiles ship here:

  v1 (``obfuscate_centurion``)  -- decimal byte-escape payload + 25-factory
      compatibility envelope. The baseline round-trip profile.
  v6 (``obfuscate_centurion_v6``) -- the v1 payload transform plus a
      seed-driven mixed literal re-encoding (Layer A: decimal \ddd / hex
      \xNN / junk-escape \c choices per byte, all of which decode back to
      identical bytes through centurion.clean_escapes) wrapped in a
      seed-driven factory envelope (Layer B: 31+ ``c3`` factories with
      self/cross chains and dead arithmetic bodies, shuffled emission order,
      seed-chosen payload slot). Every transform stays inside the inverse
      surface the v6-static deobfuscator already implements, so the marked
      pack round-trips unchanged.

v6 seed derivation table (all streams are sha256("<seed>:<tag>:<block>")
chained; ``<seed>`` defaults to sha256 of the input source text):
  tag "v6-literals"  -- per-byte encoding choice for Layer A literals
  tag "v6-envelope" -- chunk size, junk-factory count, payload slot, factory
                       kinds/chain targets/arithmetic constants, and the
                       factory emission permutation
"""
import hashlib
import re


_KEYWORDS = {
    "and", "break", "continue", "do", "else", "elseif", "end", "false",
    "for", "function", "if", "in", "local", "nil", "not", "or",
    "repeat", "return", "then", "true", "until", "while", "type", "export",
}
_OPERATORS = tuple(sorted((
    "...", "..=", "//=", "<<=", ">>=", "::", "->", "==", "~=", "<=", ">=",
    "+=", "-=", "*=", "/=", "%=", "^=", "..", "//", "<<", ">>", "&=", "|=",
    "=", "+", "-", "*", "/", "%", "^", "#", "&", "|", "~", "<", ">",
    ":", ".", "?", "(", ")", "[", "]", "{", "}", ",", ";",
), key=len, reverse=True))
_NUMBER_RE = re.compile(
    r"(?:0[xX][0-9A-Fa-f_]+(?:\.(?!\.)[0-9A-Fa-f_]*)?(?:[pP][+-]?[0-9_]+)?"
    r"|(?:[0-9][0-9_]*(?:\.(?!\.)[0-9_]*)?|\.[0-9][0-9_]*)(?:[eE][+-]?[0-9_]+)?)"
)
_SIMPLE_ESCAPES = {
    "a": "\a", "b": "\b", "f": "\f", "n": "\n", "r": "\r",
    "t": "\t", "v": "\v", "\\": "\\", "\"": "\"", "'": "'",
}


def _long_bracket_open(source, start):
    """Return (level, end-of-opener) for [=[ at start, else None."""
    if start >= len(source) or source[start] != "[":
        return None
    i = start + 1
    while i < len(source) and source[i] == "=":
        i += 1
    if i < len(source) and source[i] == "[":
        return i - start - 1, i + 1
    return None


def _skip_quoted(source, start, quote):
    i = start + 1
    while i < len(source):
        ch = source[i]
        if ch == "\\":
            if i + 1 < len(source) and source[i + 1] == "z":
                i += 2
                while i < len(source) and source[i].isspace():
                    i += 1
                continue
            i += 1
            if i < len(source) and source[i] == "\r" and i + 1 < len(source) and source[i + 1] == "\n":
                i += 2
            else:
                i += 1
            continue
        i += 1
        if ch == quote:
            break
        if ch == "\n" or ch == "\r":
            break
    return i


def _skip_long(source, start, opening):
    level, body_start = opening
    close = "]" + "=" * level + "]"
    end = source.find(close, body_start)
    return len(source) if end < 0 else end + len(close)


def _skip_template(source, start):
    """Find a Luau backtick string, including nested interpolation syntax."""
    i = start + 1
    n = len(source)
    while i < n:
        ch = source[i]
        if ch == "\\":
            i += 2
            continue
        if ch == "`":
            return i + 1
        if ch == "{":
            i += 1
            depth = 1
            while i < n and depth:
                ch = source[i]
                if ch in "\"'":
                    i = _skip_quoted(source, i, ch)
                    continue
                if ch == "[":
                    opening = _long_bracket_open(source, i)
                    if opening:
                        i = _skip_long(source, i, opening)
                        continue
                if source.startswith("--", i):
                    opening = _long_bracket_open(source, i + 2)
                    if opening:
                        i = _skip_long(source, i + 2, opening)
                    else:
                        end = source.find("\n", i + 2)
                        i = n if end < 0 else end + 1
                    continue
                if ch == "`":
                    i = _skip_template(source, i)
                    continue
                if ch == "{":
                    depth += 1
                elif ch == "}":
                    depth -= 1
                i += 1
            continue
        i += 1
    return n


def _lex(source):
    """Tokenize enough Luau for safe literal rewriting and conservative locals."""
    out = []
    i = 0
    line = 0
    n = len(source)

    def push(kind, start, end, start_line):
        out.append({"kind": kind, "text": source[start:end], "start": start,
                    "end": end, "line": start_line})

    while i < n:
        start = i
        start_line = line
        ch = source[i]
        if ch.isspace():
            i += 1
            while i < n and source[i].isspace():
                i += 1
            push("ws", start, i, start_line)
            line += source[start:i].count("\n")
            continue
        if source.startswith("--", i):
            opening = _long_bracket_open(source, i + 2)
            if opening:
                i = _skip_long(source, i + 2, opening)
            else:
                end = source.find("\n", i + 2)
                i = n if end < 0 else end
            push("comment", start, i, start_line)
            line += source[start:i].count("\n")
            continue
        if ch in "\"'":
            i = _skip_quoted(source, i, ch)
            push("string", start, i, start_line)
            line += source[start:i].count("\n")
            continue
        if ch == "[":
            opening = _long_bracket_open(source, i)
            if opening:
                i = _skip_long(source, i, opening)
                push("long_string", start, i, start_line)
                line += source[start:i].count("\n")
                continue
        if ch == "`":
            i = _skip_template(source, i)
            push("template", start, i, start_line)
            line += source[start:i].count("\n")
            continue
        if ch.isalpha() or ch == "_":
            i += 1
            while i < n and (source[i].isalnum() or source[i] == "_"):
                i += 1
            text = source[start:i]
            push("keyword" if text in _KEYWORDS else "ident", start, i, start_line)
            continue
        number = _NUMBER_RE.match(source, i)
        if number:
            i = number.end()
            push("number", start, i, start_line)
            continue
        operator = next((op for op in _OPERATORS if source.startswith(op, i)), None)
        if operator:
            i += len(operator)
            push("symbol", start, i, start_line)
            continue
        i += 1
        push("symbol", start, i, start_line)
    return out


def _decode_short_string(token):
    """Decode a short Lua/Luau literal to its byte sequence."""
    text = token
    if len(text) < 2 or text[-1] != text[0] or text[0] not in "\"'":
        return None
    body = text[1:-1]
    chars = []
    i = 0
    while i < len(body):
        ch = body[i]
        if ch != "\\":
            chars.append(ch)
            i += 1
            continue
        if i + 1 >= len(body):
            return None
        nxt = body[i + 1]
        if nxt in _SIMPLE_ESCAPES:
            chars.append(_SIMPLE_ESCAPES[nxt])
            i += 2
            continue
        if nxt in "\r\n":
            if nxt == "\r" and i + 2 < len(body) and body[i + 2] == "\n":
                i += 3
            else:
                i += 2
            chars.append("\n")
            continue
        if nxt == "z":
            i += 2
            while i < len(body) and body[i].isspace():
                i += 1
            continue
        if nxt in "xX":
            if i + 3 >= len(body) or not re.fullmatch(r"[0-9A-Fa-f]{2}", body[i + 2:i + 4]):
                return None
            chars.append(chr(int(body[i + 2:i + 4], 16)))
            i += 4
            continue
        if nxt == "u" and i + 2 < len(body) and body[i + 2] == "{":
            close = body.find("}", i + 3)
            if close < 0:
                return None
            try:
                codepoint = int(body[i + 3:close], 16)
                chars.append(chr(codepoint))
            except (ValueError, OverflowError):
                return None
            i = close + 1
            continue
        if nxt.isdigit():
            end = i + 1
            while end < len(body) and end < i + 4 and body[end].isdigit():
                end += 1
            chars.append(chr(int(body[i + 1:end]) % 256))
            i = end
            continue
        # Luau follows Lua's permissive unknown-escape rule: \q means q.
        chars.append(nxt)
        i += 2

    byte_values = []
    for ch in chars:
        codepoint = ord(ch)
        if codepoint <= 255:
            byte_values.append(codepoint)
        else:
            byte_values.extend(ch.encode("utf-8"))
    return bytes(byte_values)


def _decode_long_string(token):
    opening = _long_bracket_open(token, 0)
    if not opening:
        return None
    level, body_start = opening
    close = "]" + "=" * level + "]"
    if not token.endswith(close):
        return None
    body = token[body_start:-len(close)]
    # Lua long strings discard the first newline and normalize source newlines.
    if body.startswith("\r\n"):
        body = body[2:]
    elif body.startswith("\n") or body.startswith("\r"):
        body = body[1:]
    body = body.replace("\r\n", "\n").replace("\r", "\n")
    values = bytearray()
    for ch in body:
        codepoint = ord(ch)
        if codepoint <= 255:
            values.append(codepoint)
        else:
            values.extend(ch.encode("utf-8"))
    return bytes(values)


def _quote_bytes(data):
    return '"' + "".join("\\%03d" % byte for byte in data) + '"'


def _seed_bytes(seed_text, tag):
    """Endless deterministic byte stream: sha256("<seed>:<tag>:<block>") chain.

    The v6 profile's only randomness source. Same seed + same tag replays the
    identical stream; distinct tags never collide because the tag is hashed in.
    """
    counter = 0
    while True:
        block = hashlib.sha256(("%s:%s:%d" % (seed_text, tag, counter))
                               .encode("utf-8", "surrogatepass")).digest()
        for byte in block:
            yield byte
        counter += 1


# Letters whose junk-escape form `\c` is a plain identity escape in Luau
# (the permissive `\q` == `q` rule). Every escape introducer is excluded in
# BOTH cases -- \a \b \f \n \r \t \v \x \z \u -- so a junk byte can never be
# re-read as a meaningful escape. Digits never junk-encode either: `\5` would
# start a numeric escape.
_V6_JUNK_LETTERS = frozenset("cdeghijklmopqswyCDGHIJKLMOPQSWY")

# Byte values with a simple-escape spelling clean_escapes preserves verbatim.
_V6_SIMPLE_ESCAPES = {
    7: "\\a", 8: "\\b", 12: "\\f", 10: "\\n", 13: "\\r", 9: "\\t",
    11: "\\v", 92: "\\\\", 34: '\\"',
}


def _quote_bytes_v6(data, rng):
    r"""Seed-driven mixed re-encoding of a literal's byte sequence.

    Each byte picks between decimal \ddd, hex \xNN, and -- for junk-safe
    letters and simple-escape bytes -- the \c form. All three spellings hold
    the same byte value in Luau, and all three decode through
    centurion.clean_escapes, so the mixed encoding is invisible to the
    round-trip. The choice order is consumed from `rng` in byte order, which
    makes the output a pure function of (data, seed).
    """
    out = ['"']
    for byte in data:
        modes = ["dec", "hex"]
        ch = chr(byte)
        if ch in _V6_JUNK_LETTERS:
            # Doubled: junk escapes are the v6 signature, bias them in.
            modes += ["junk", "junk"]
        if byte in _V6_SIMPLE_ESCAPES:
            modes.append("simple")
        mode = modes[next(rng) % len(modes)]
        if mode == "dec":
            out.append("\\%03d" % byte)
        elif mode == "hex":
            out.append("\\x%02X" % byte)
        elif mode == "junk":
            out.append("\\" + ch)
        else:
            out.append(_V6_SIMPLE_ESCAPES[byte])
    out.append('"')
    return "".join(out)


def _parse_local_decl(sig, i):
    """Parse local's declared names; return (names, simple, equals-index, func)."""
    j = i + 1
    if j < len(sig) and sig[j]["text"] == "function":
        j += 1
        names = [j] if j < len(sig) and sig[j]["kind"] == "ident" else []
        return names, bool(names), None, True

    names = []
    simple = True
    expect_name = True
    while j < len(sig):
        tok = sig[j]
        if expect_name:
            if tok["kind"] != "ident":
                return names, False, None, False
            names.append(j)
            j += 1
            expect_name = False
            continue
        text = tok["text"]
        if text == "=":
            return names, simple, j, False
        if text == ",":
            j += 1
            expect_name = True
            continue
        if text in (":", "<"):
            simple = False
            # Skip a type annotation or local attribute to the next top-level
            # comma/equal. Nested generic/table/function types are tolerated.
            depths = {"(": 0, "[": 0, "{": 0, "<": 0}
            close_to_open = {")": "(", "]": "[", "}": "{", ">": "<"}
            j += 1
            while j < len(sig):
                cur = sig[j]["text"]
                if cur in depths:
                    depths[cur] += 1
                elif cur in close_to_open and depths[close_to_open[cur]]:
                    depths[close_to_open[cur]] -= 1
                if not any(depths.values()) and cur in (",", "="):
                    break
                if sig[j]["line"] != sig[j - 1]["line"] and not any(depths.values()):
                    return names, False, None, False
                j += 1
            continue
        return names, False, None, False
    return names, False, None, False


def _local_aliases(tokens, seed):
    """Mangle unambiguous top-level locals only; ambiguity disables a name."""
    sig = [t for t in tokens if t["kind"] not in ("ws", "comment")]
    if not sig or any(t["kind"] == "template" for t in sig):
        return {}

    local_counts = {}
    root_decls = {}
    parameter_names = set()
    loop_names = set()
    typed_syntax = any(t["text"] == "type" for t in sig)
    blocks = []
    balanced = True

    for i, tok in enumerate(sig):
        text = tok["text"]
        if text == "local":
            names, simple, eq_i, is_func = _parse_local_decl(sig, i)
            # All recognized declared names count as possible shadow bindings.
            for ni in names:
                name = sig[ni]["text"]
                local_counts[name] = local_counts.get(name, 0) + 1
            if not simple:
                typed_syntax = True
            if not blocks and simple and names and (eq_i is not None or is_func):
                for ni in names:
                    name = sig[ni]["text"]
                    root_decls.setdefault(name, []).append((ni, eq_i, is_func))

        if text in ("for", "while"):
            j = i + 1
            while j < len(sig) and sig[j]["text"] not in ("in", "=", "do", "end"):
                if sig[j]["kind"] == "ident":
                    loop_names.add(sig[j]["text"])
                j += 1
            blocks.append({"kind": "loop", "await_do": True})
        elif text == "function":
            # Parameters (and type names in annotations) are all treated as
            # shadows. This may reduce mangling, but avoids capturing a name.
            open_i = i + 1
            while open_i < len(sig) and sig[open_i]["text"] not in ("(", "do", "end"):
                open_i += 1
            if open_i < len(sig) and sig[open_i]["text"] == "(":
                depth = 0
                close_i = None
                for k in range(open_i, len(sig)):
                    if sig[k]["text"] == "(":
                        depth += 1
                    elif sig[k]["text"] == ")":
                        depth -= 1
                        if depth == 0:
                            close_i = k
                            break
                if close_i is not None:
                    for p in sig[open_i + 1:close_i]:
                        if p["kind"] == "ident":
                            parameter_names.add(p["text"])
                    if any(p["text"] == ":" for p in sig[i:open_i]):
                        parameter_names.add("self")
                    if any(p["text"] == ":" for p in sig[open_i + 1:close_i]):
                        typed_syntax = True
                    if close_i + 1 < len(sig) and sig[close_i + 1]["text"] == ":":
                        typed_syntax = True
            blocks.append({"kind": "function"})
        elif text == "if":
            blocks.append({"kind": "if"})
        elif text == "repeat":
            blocks.append({"kind": "repeat"})
        elif text == "do":
            if blocks and blocks[-1]["kind"] == "loop" and blocks[-1]["await_do"]:
                blocks[-1]["await_do"] = False
            else:
                blocks.append({"kind": "do"})
        elif text == "end":
            if not blocks or blocks[-1]["kind"] == "repeat":
                balanced = False
                break
            blocks.pop()
        elif text == "until":
            if not blocks or blocks[-1]["kind"] != "repeat":
                balanced = False
                break
            blocks.pop()

    if blocks:
        balanced = False
    if not balanced or typed_syntax:
        return {}

    # A root-local binding is unsafe to mangle if a same-spelled occurrence
    # can be a parameter, for-loop variable, earlier global, type, field, or
    # table key. References in fields/keys are left as their original names.
    reserved = {t["text"] for t in sig if t["kind"] in ("ident", "keyword")}
    result = {}
    counter = 0
    for name, decls in root_decls.items():
        if len(decls) != 1 or local_counts.get(name) != 1:
            continue
        if name in parameter_names or name in loop_names:
            continue
        decl_i, eq_i, is_func = decls[0]
        if eq_i is not None:
            # Only rename simple, single-line initializers. A line-continuation
            # or a self-reference would change Lua's local-initializer scope.
            eq_line = sig[eq_i]["line"]
            end_i = eq_i + 1
            rhs = []
            paren = bracket = brace = 0
            for k in range(eq_i + 1, len(sig)):
                t = sig[k]
                if t["line"] != eq_line:
                    break
                x = t["text"]
                if x == ";" and not (paren or bracket or brace):
                    end_i = k
                    break
                if x == "(": paren += 1
                elif x == ")": paren -= 1
                elif x == "[": bracket += 1
                elif x == "]": bracket -= 1
                elif x == "{": brace += 1
                elif x == "}": brace -= 1
                rhs.append(k)
                end_i = k + 1
            if not rhs or paren or bracket or brace:
                continue
            if any(sig[k]["kind"] == "ident" and sig[k]["text"] == name for k in rhs):
                continue
            # Any nested multiline/continuation expression is conservatively
            # left untouched.
            if any(sig[k]["text"] in ("function", "if", "for", "while", "repeat")
                   for k in rhs):
                continue
            last = sig[rhs[-1]]["text"]
            if last in ("=", "+", "-", "*", "/", "%", "^", "..", "//",
                        "and", "or", ",", ".", ":", "::", "(", "[", "{"):
                continue
            if end_i < len(sig) and sig[end_i]["line"] > eq_line and sig[end_i]["text"] in (
                    ".", ":", "[", "(", "+", "-", "*", "/", "%", "^", "..", "//"):
                continue
        elif not is_func:
            continue

        # No same-named value use before the local becomes visible.
        unsafe_before = False
        for k, t in enumerate(sig):
            if k == decl_i or t["kind"] != "ident" or t["text"] != name or k > decl_i:
                continue
            prev = sig[k - 1]["text"] if k else ""
            nxt = sig[k + 1]["text"] if k + 1 < len(sig) else ""
            if prev in (".", ":", "::") or nxt == "::":
                continue
            unsafe_before = True
            break
        if unsafe_before:
            continue

        # Allocate deterministic, collision-free aliases. Seed influences the
        # names, while the default seed is derived from the input source.
        while True:
            digest = hashlib.sha256((str(seed) + ":" + str(counter) + ":" + name).encode("utf-8")).hexdigest()[:8]
            alias = "_c" + digest
            counter += 1
            if alias not in reserved:
                reserved.add(alias)
                break
        result[name] = (decl_i, alias)
    return result


def _encoded_strings(tokens):
    values = {}
    for i, tok in enumerate(tokens):
        if tok["kind"] == "string":
            data = _decode_short_string(tok["text"])
            if data is not None:
                values[i] = _quote_bytes(data)
        elif tok["kind"] == "long_string":
            data = _decode_long_string(tok["text"])
            if data is not None:
                values[i] = _quote_bytes(data)
    return values


def _encoded_strings_v6(tokens, seed_text):
    r"""v6 string edits: mixed-encode short literals, decimal-encode long ones.

    Long strings keep the pure \ddd form because their value can contain any
    byte pattern; the mixed encoder only claims short literals, where the
    junk-escape idiom reads naturally. Template strings stay untouched, same
    as in the v1 transform. The rng is consumed in token order, so the edit
    set is deterministic for a given seed.
    """
    values = {}
    rng = _seed_bytes(seed_text, "v6-literals")
    for i, tok in enumerate(tokens):
        if tok["kind"] == "string":
            data = _decode_short_string(tok["text"])
            if data is not None:
                values[i] = _quote_bytes_v6(data, rng)
        elif tok["kind"] == "long_string":
            data = _decode_long_string(tok["text"])
            if data is not None:
                values[i] = _quote_bytes(data)
    return values


def obfuscate_luau(source, seed=None, mixed_strings=False):
    """Return a deterministic, generic obfuscation of Luau source.

    String and long-string values are rewritten as decimal byte escapes (or,
    with ``mixed_strings``, as the seed-driven decimal/hex/junk-escape mix of
    the v6 profile); ordinary comments are removed (Luau directives such as
    ``--!strict`` are retained); and confidently resolved top-level locals
    are renamed. Newlines are kept as statement boundaries. This is source
    obfuscation for testing and packaging, not a Centurion-compatible VM
    obfuscator.
    """
    if not isinstance(source, str):
        raise TypeError("source must be text")
    tokens = _lex(source)
    seed = str(seed) if seed is not None else hashlib.sha256(source.encode("utf-8", "surrogatepass")).hexdigest()
    aliases = _local_aliases(tokens, seed)
    if mixed_strings:
        string_edits = _encoded_strings_v6(tokens, seed)
    else:
        string_edits = _encoded_strings(tokens)

    sig = [i for i, t in enumerate(tokens) if t["kind"] not in ("ws", "comment")]
    sig_token = [tokens[i] for i in sig]
    decl_by_token = {}
    alias_by_name = {}
    for name, (decl_i, alias) in aliases.items():
        alias_by_name[name] = alias
        decl_by_token[id(sig_token[decl_i])] = alias

    # Candidate occurrences are lexical identifiers in the top-level binding's
    # file-wide scope; members and named table keys are not variable references.
    replacements = {}
    brace_depth = 0
    sig_pos = {token_index: j for j, token_index in enumerate(sig)}
    for ti, tok in enumerate(tokens):
        if tok["kind"] == "symbol" and tok["text"] == "}":
            brace_depth = max(0, brace_depth - 1)
        if tok["kind"] == "ident" and tok["text"] in alias_by_name:
            alias = alias_by_name[tok["text"]]
            j = sig_pos.get(ti)
            if j is not None and id(tok) in decl_by_token:
                replacements[ti] = decl_by_token[id(tok)]
            elif j is not None:
                prev = sig_token[j - 1]["text"] if j else ""
                nxt = sig_token[j + 1]["text"] if j + 1 < len(sig_token) else ""
                if prev in (".", ":", "::") or nxt == "::":
                    pass
                elif brace_depth and nxt == "=":
                    pass  # named table key / record field
                else:
                    replacements[ti] = alias
        if tok["kind"] == "symbol" and tok["text"] == "{":
            brace_depth += 1

    # Rebuild from tokens: preserve one newline when a gap had a line boundary,
    # collapse other trivia to one space, strip non-directive comments, and
    # replace literals/names without touching token contents.
    out = []
    pending_newline = False
    pending_directives = []
    have_token = False
    for i, tok in enumerate(tokens):
        kind, text = tok["kind"], tok["text"]
        if kind == "ws":
            pending_newline = pending_newline or "\n" in text or "\r" in text
            continue
        if kind == "comment":
            if text.startswith("--!"):
                pending_directives.append(text)
            pending_newline = pending_newline or "\n" in text or "\r" in text or text.startswith("--!")
            continue
        if have_token:
            if pending_directives:
                out.append("\n" if not out or not out[-1].endswith("\n") else "")
                out.extend(pending_directives)
                out.append("\n")
            elif pending_newline:
                out.append("\n")
            else:
                out.append(" ")
        elif pending_directives:
            out.extend(pending_directives)
            out.append("\n")
        elif pending_newline:
            out.append("\n")
        pending_directives = []
        pending_newline = False
        transformed = replacements.get(i, string_edits.get(i, text))
        out.append(transformed)
        have_token = True

    if pending_directives:
        if out and not out[-1].endswith("\n"):
            out.append("\n")
        out.extend(pending_directives)
        out.append("\n")
    elif pending_newline:
        out.append("\n")
    return "".join(out)


def obfuscate_luau_v6(source, seed=None):
    """Layer-A payload transform for the v6 profile.

    The v1 transform (comment strip minus directives, conservative top-level
    local renames) plus seed-driven mixed literal re-encoding: every short
    string literal is respelled byte-by-byte from {\\ddd, \\xNN, junk \\c,
    simple escapes}. Value-preserving by construction -- each spelling holds
    the same byte in Luau -- and fully inside the deobfuscator's inverse
    surface: ``clean_escapes`` decodes every one of these forms, so
    ``clean_escapes(obfuscate_luau_v6(src, s))`` is the round-trip target.
    """
    return obfuscate_luau(source, seed=seed, mixed_strings=True)


CENTURION_PACK_MARKER = "--[[CENTURION-DERIVED-PACK:v1]]"
_CENTURION_PAYLOAD_BEGIN = "-- CENTURION-DERIVED-PAYLOAD-BEGIN"
_CENTURION_PAYLOAD_END = "-- CENTURION-DERIVED-PAYLOAD-END"


def obfuscate_centurion(source, seed=None):
    """Build an executable Centurion-derived v6 test pack around Luau source.

    The envelope deliberately matches the v6 `c3[N]=function(Z)` shape this
    repository knows how to fingerprint. Its 25 factories are a compatibility
    signature, not a claim to reproduce Centurion's private VM. The code is
    lexically obfuscated, byte-escaped, then loaded in the same environment.
    """
    if not isinstance(source, str):
        raise TypeError("source must be text")
    seed_text = str(seed) if seed is not None else hashlib.sha256(
        source.encode("utf-8", "surrogatepass")).hexdigest()
    runtime_source = obfuscate_luau(source, seed=seed_text)
    try:
        payload = runtime_source.encode("latin-1")
        encoding = "latin-1"
    except UnicodeEncodeError:
        payload = runtime_source.encode("utf-8")
        encoding = "utf-8"

    seed_hash = hashlib.sha256(seed_text.encode("utf-8", "surrogatepass")).digest()
    chunk_size = 48 + seed_hash[0] % 49
    chunks = [payload[i:i + chunk_size] for i in range(0, len(payload), chunk_size)] or [b""]
    payload_lines = ["    " + _quote_bytes(chunk) + "," for chunk in chunks]

    lines = [
        CENTURION_PACK_MARKER,
        "-- Centurion-derived v1 source pack; synthetic compatibility profile.",
        "-- CENTURION-DERIVED-ENCODING:%s" % encoding,
        _CENTURION_PAYLOAD_BEGIN,
        "local __CENT_PAYLOAD = {",
    ]
    lines.extend(payload_lines)
    lines += [
        "}",
        _CENTURION_PAYLOAD_END,
        "local c3 = {}",
        "c3[1]=function(Z)return table.concat(__CENT_PAYLOAD)end",
    ]
    for i in range(2, 26):
        lines.append("c3[%d]=function(Z)return c3[%d]end" % (i, i))
    lines += [
        "return select(2, \"Centurion-derived v1 test profile | c3 compatibility pack\", function(...) ",
        "  local __CENT_SOURCE = c3[1]()",
        "  local __CENT_LOAD = loadstring or load",
        "  if not __CENT_LOAD then error(\"loadstring unavailable\", 0) end",
        "  local __CENT_CHUNK, __CENT_ERR = __CENT_LOAD(__CENT_SOURCE)",
        "  if not __CENT_CHUNK then error(__CENT_ERR, 0) end",
        "  if setfenv and getfenv then setfenv(__CENT_CHUNK, getfenv()) end",
        "  return __CENT_CHUNK(...) ",
        "end)(...)",
        "",
    ]
    return "\n".join(lines)


# v6 envelope sizing. fingerprint() routes a file to v6-static only with
# >= 50 "c3[" occurrences and > 20 "=function(Z)" occurrences, so the v6
# envelope guarantees (with margin, for every seed):
#   factories  >= 31                     -> "=function(Z)" count >= 31
#   c3 refs    = n + chain/self bodies + 1 boot ref >= 56
_CENTURION_V6_MIN_FACTORIES = 31
_CENTURION_V6_REF_FLOOR = 56


def _v6_seeded_shuffle(items, rng):
    """Deterministic Fisher-Yates driven by the seed stream (mod-bias fine:
    this shuffles pack cosmetics, not cryptography)."""
    items = list(items)
    for i in range(len(items) - 1, 0, -1):
        j = next(rng) % (i + 1)
        items[i], items[j] = items[j], items[i]
    return items


def obfuscate_centurion_v6(source, seed=None):
    """Build an executable Centurion-derived v6 test pack around Luau source.

    Layer A: the payload is ``obfuscate_luau_v6`` output (mixed literal
    encodings) stored as pure \\ddd chunk literals between the marked
    payload comments -- exactly what ``extract_centurion_payload`` accepts,
    so the v6 pack reuses the v1 marker and the deobfuscator's marked path
    is untouched.

    Layer B: a seed-driven ``c3`` factory envelope -- 31+ factories with the
    payload factory at a seed-chosen slot, junk factories split between
    self/cross chains (``c3[i]=function(Z)return c3[j]end``) and dead
    arithmetic bodies, emitted in a seed-shuffled order. Chain bodies are
    guaranteed in sufficient number to clear the v6-static fingerprint
    thresholds with margin for every seed. The boot resolves the payload
    slot through a local alias, then loads it with the same
    ``loadstring or load`` + setfenv guard + ``(...)`` pass-through the v1
    boot uses. Junk factories are never called; they exist for shape.
    """
    if not isinstance(source, str):
        raise TypeError("source must be text")
    seed_text = str(seed) if seed is not None else hashlib.sha256(
        source.encode("utf-8", "surrogatepass")).hexdigest()
    runtime_source = obfuscate_luau_v6(source, seed=seed_text)
    try:
        payload = runtime_source.encode("latin-1")
        encoding = "latin-1"
    except UnicodeEncodeError:
        payload = runtime_source.encode("utf-8")
        encoding = "utf-8"

    rng = _seed_bytes(seed_text, "v6-envelope")

    # Payload chunks: same framing as v1 (pure \ddd literals, one per line),
    # seed-derived chunk size.
    chunk_size = 48 + next(rng) % 49
    chunks = [payload[i:i + chunk_size] for i in range(0, len(payload), chunk_size)] or [b""]
    payload_lines = ["    " + _quote_bytes(chunk) + "," for chunk in chunks]

    # Factory census: one payload factory plus seed-many junk factories.
    junk_count = (_CENTURION_V6_MIN_FACTORIES - 1) + next(rng) % 7      # 30..36
    n = junk_count + 1                                                   # total slots
    payload_idx = 1 + next(rng) % n                                      # payload slot
    # Every assignment (n) and the boot reference (1) count toward "c3[";
    # force enough chain/self bodies to clear the floor for any seed.
    required_chain = max(0, _CENTURION_V6_REF_FLOOR - n - 1)

    factories = []                                                       # (slot, line)
    for slot in range(1, n + 1):
        if slot == payload_idx:
            factories.append((slot, "c3[%d]=function(Z)return table.concat(__CENT_PAYLOAD)end" % slot))
            continue
        k = slot - 1 if slot < payload_idx else slot - 2                 # junk rank 0..junk_count-1
        if k < required_chain:
            kind = "chain" if next(rng) % 2 else "self"
        else:
            kind = ("chain", "self", "arith")[next(rng) % 3]
        if kind == "arith":
            a = 2 + next(rng) % 97
            b = 2 + next(rng) % 89
            c = next(rng) % 251
            factories.append((slot,
                "c3[%d]=function(Z)local q=%d*%d+%d if Z then return q end return q-%d end"
                % (slot, a, b, c, a)))
        else:
            target = 1 + next(rng) % n if kind == "chain" else slot
            factories.append((slot, "c3[%d]=function(Z)return c3[%d]end" % (slot, target)))

    lines = [
        CENTURION_PACK_MARKER,
        "-- Centurion-derived v6 source pack; synthetic compatibility profile.",
        "-- CENTURION-DERIVED-ENCODING:%s" % encoding,
        _CENTURION_PAYLOAD_BEGIN,
        "local __CENT_PAYLOAD = {",
    ]
    lines.extend(payload_lines)
    lines += [
        "}",
        _CENTURION_PAYLOAD_END,
        "local c3 = {}",
    ]
    # Shuffled emission: every assignment is self-contained, so any order is
    # valid; the permutation is seed-derived cosmetics, not behavior.
    for _, line in _v6_seeded_shuffle(factories, rng):
        lines.append(line)
    lines += [
        "local __CENT_GATE = c3[%d]" % payload_idx,
        "return select(2, \"Centurion-derived v6 test profile | c3 compatibility pack\", function(...) ",
        "  local __CENT_SOURCE = __CENT_GATE()",
        "  local __CENT_LOAD = loadstring or load",
        "  if not __CENT_LOAD then error(\"loadstring unavailable\", 0) end",
        "  local __CENT_CHUNK, __CENT_ERR = __CENT_LOAD(__CENT_SOURCE)",
        "  if not __CENT_CHUNK then error(__CENT_ERR, 0) end",
        "  if setfenv and getfenv then setfenv(__CENT_CHUNK, getfenv()) end",
        "  return __CENT_CHUNK(...) ",
        "end)(...)",
        "",
    ]
    return "\n".join(lines)


def extract_centurion_payload(source):
    """Extract the decoded source from our marked v1 test profile, else None."""
    if not isinstance(source, str) or CENTURION_PACK_MARKER not in source:
        return None
    pattern = re.escape(_CENTURION_PAYLOAD_BEGIN) + r"\n(.*?)\n" + re.escape(_CENTURION_PAYLOAD_END)
    block = re.search(pattern, source, re.S)
    encoding_match = re.search(r"^-- CENTURION-DERIVED-ENCODING:(latin-1|utf-8)$",
                               source, re.M)
    if not block or not encoding_match:
        return None
    literals = re.findall(r'"((?:\\[0-9]{3})*)"', block.group(1))
    if not literals:
        return None
    data = bytearray()
    for literal in literals:
        if len(literal) % 4:
            return None
        for i in range(0, len(literal), 4):
            if literal[i] != "\\" or not literal[i + 1:i + 4].isdigit():
                return None
            data.append(int(literal[i + 1:i + 4]))
    try:
        return bytes(data).decode(encoding_match.group(1))
    except UnicodeDecodeError:
        return None
