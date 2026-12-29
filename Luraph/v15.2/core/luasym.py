import math
import struct
import unicodedata

class Unsupported(Exception):
    pass

class LTable:
    __slots__ = ("h", "tid", "meta")

    def __init__(self, h=None, tid=None):
        self.h = h if h is not None else {}
        self.tid = tid
        self.meta = None

    def get(self, k):
        return self.h.get(norm_key(k))

    def set(self, k, v):
        k = norm_key(k)
        if v is None:
            self.h.pop(k, None)
        else:
            self.h[k] = v

    def length(self):
        n = 0
        while (n + 1) in self.h:
            n += 1
        return n

    def __repr__(self):
        return "LTable#%s" % (self.tid if self.tid is not None else id(self))

class Buf:
    __slots__ = ("data",)

    def __init__(self, data):
        self.data = bytearray(data)

class Builtin:
    __slots__ = ("name", "fn")

    def __init__(self, name, fn=None):
        self.name = name
        self.fn = fn

    def __repr__(self):
        return "Builtin(%s)" % self.name

class LuaFunc:
    """A Lua function from the source AST (VM helpers such as e:G3)."""
    __slots__ = ("node", "env")

    def __init__(self, node, env):
        self.node = node
        self.env = env

def norm_key(k):
    if type(k) is int or type(k) is bytes:
        return k
    # isfinite must come first: int(float("inf")) raises OverflowError and
    # int(float("nan")) raises ValueError, and inf/nan are legal Lua keys.
    if isinstance(k, float) and math.isfinite(k) and k == int(k):
        return int(k)
    if isinstance(k, Expr):
        raise Unsupported("symbolic table key on a concrete table: %r" % (k,))
    return k

class Expr:
    """Symbolic value. Subclasses are plain data; `pure` means evaluation has
    no side effects (calls are always materialized into temps)."""
    pure = True

    def __repr__(self):
        return "<%s %s>" % (type(self).__name__, self.__dict__)

class Const(Expr):
    def __init__(self, v):
        self.v = v

class Reg(Expr):
    def __init__(self, n):
        self.n = n

    def __eq__(self, o):
        return isinstance(o, Reg) and o.n == self.n

    def __hash__(self):
        return hash(("reg", self.n))

class Pseudo(Expr):
    """Hidden VM state (numeric/generic for-loop variables), per loop depth."""

    def __init__(self, name, depth):
        self.name, self.depth = name, depth

    def __eq__(self, o):
        return isinstance(o, Pseudo) and (o.name, o.depth) == (self.name, self.depth)

    def __hash__(self):
        return hash(("pseudo", self.name, self.depth))

class Global(Expr):
    def __init__(self, name):
        self.name = name

class Upval(Expr):
    def __init__(self, idx):
        self.idx = idx

    def __eq__(self, o):
        return isinstance(o, Upval) and o.idx == self.idx

    def __hash__(self):
        return hash(("upv", self.idx))

class Index(Expr):
    def __init__(self, obj, key):
        self.obj, self.key = obj, key

class Bin(Expr):
    def __init__(self, op, a, b):
        self.op, self.a, self.b = op, a, b

class Un(Expr):
    def __init__(self, op, a):
        self.op, self.a = op, a

class IfExp(Expr):
    def __init__(self, c, a, b):
        self.c, self.a, self.b = c, a, b

class TempVal(Expr):
    """i-th value (1-based) of a materialized call."""

    def __init__(self, t, i):
        self.t, self.i = t, i

    def __eq__(self, o):
        return isinstance(o, TempVal) and (o.t, o.i) == (self.t, self.i)

    def __hash__(self):
        return hash(("tv", self.t, self.i))

class Vararg(Expr):
    """i-th value of the function's varargs (1-based)."""

    def __init__(self, i):
        self.i = i

class NewTable(Expr):
    def __init__(self, items=None):
        self.items = items or []

class ClosureExpr(Expr):
    def __init__(self, proto, upvals):
        self.proto, self.upvals = proto, upvals

class Multi:
    """Values of a call / vararg expression: fixed prefix + optional tail."""

    def __init__(self, items, tail=None):
        self.items, self.tail = list(items), tail

    def first(self):
        if self.items:
            return self.items[0]
        if self.tail is not None:
            return self.tail.at(1)
        return None

class TempTail:
    def __init__(self, t, start=1):
        self.t, self.start = t, start

    def at(self, i):
        return TempVal(self.t, self.start + i - 1)

    def drop(self, k):
        return TempTail(self.t, self.start + k)

class VarargTail:
    def __init__(self, start=1):
        self.start = start

    def at(self, i):
        return Vararg(self.start + i - 1)

    def drop(self, k):
        return VarargTail(self.start + k)

class SymList:
    """A table built by table.pack / {...} whose length may be symbolic:
    positions 1..len(items) are known, then `tail` (a Multi tail) follows
    starting at position len(items)+1 + shift. `n` field reads give Len."""

    def __init__(self, items, tail=None, nkey=None):
        self.items = list(items)
        self.tail = tail
        self.nkey = nkey
        self.extra = {}

    def count_expr(self):
        if self.tail is None:
            return len(self.items)
        return Bin("Add", TailCount(self.tail), len(self.items)) if self.items else TailCount(self.tail)

class TailCount(Expr):
    def __init__(self, tail):
        self.tail = tail

class RegFile:
    """The VM register array: z[n] reads Reg(n), writes emit assignments."""

class EnvTable:
    """getfenv() of the script: indexing gives globals."""

class UpContainer:
    """Stand-in for the table an upvalue box points into (box[4] in Luraph's
    {[4]=registers,[7]=index} boxes): any index of it is the upvalue."""

    def __init__(self, idx):
        self.idx = idx

class BreakSig(Exception):
    pass

class ContinueSig(Exception):
    pass

class ReturnSig(Exception):
    def __init__(self, values):
        self.values = values

class YieldSig(Exception):
    """Reached a dispatch loop (instruction boundary)."""

    def __init__(self, node):
        self.node = node

def truthy(v):
    return not (v is None or v is False)

def is_sym(v):
    return isinstance(v, Expr)

def lua_num(v):
    if isinstance(v, bool) or v is None:
        return None
    if isinstance(v, (int, float)):
        return v
    if isinstance(v, bytes):
        try:
            s = v.decode("latin-1").strip()
            return int(s, 0) if s.lower().startswith(("0x", "-0x")) else float(s)
        except ValueError:
            return None
    return None

def fix_int(x):
    if isinstance(x, float) and x.is_integer() and abs(x) < 2 ** 63:
        return int(x)
    return x

def _pow(a, b):
    """C pow() semantics (what Luau's ^ uses). Python's ** differs exactly
    where it matters here: 0^-n raises ZeroDivisionError instead of giving
    inf, a negative base with a fractional exponent returns complex instead
    of nan, and overflow raises OverflowError instead of saturating to inf."""
    if a == 0 and b < 0:
        # pow(+-0, -odd) = -+inf, pow(+-0, -even or -fractional) = +inf
        if math.copysign(1.0, a) < 0 and b % 2 == 1:
            return float("-inf")
        return float("inf")
    if a < 0 and math.isfinite(b) and b != math.floor(b):
        # math.floor would raise OverflowError on +-inf (legal Lua exponents)
        return float("nan")
    try:
        r = float(a) ** float(b)
    except OverflowError:
        # only reachable with an integral b (fractional negative base returned
        # nan above): sign follows the parity of the exponent
        return float("-inf") if (a < 0 and b % 2 == 1) else float("inf")
    except ZeroDivisionError:  # defensive; a == 0 handled above
        return float("inf")
    if isinstance(r, complex):  # defensive; should be unreachable
        return float("nan")
    return r

def arith(op, a, b):
    if op == "Add":
        return fix_int(a + b)
    if op == "Sub":
        return fix_int(a - b)
    if op == "Mul":
        return fix_int(a * b)
    if op == "Div":
        if b == 0:
            if a == 0:
                return float("nan")
            return math.copysign(float("inf"), a) * (1 if not (isinstance(b, float) and math.copysign(1, b) < 0) else -1)
        return fix_int(a / b)
    if op == "FloorDiv":
        if b == 0:
            return arith("Div", a, b)
        return fix_int(math.floor(a / b)) if isinstance(a, float) or isinstance(b, float) else a // b
    if op == "Mod":
        if b == 0:
            return float("nan")
        if isinstance(a, int) and isinstance(b, int):
            return a % b
        r = math.fmod(a, b)
        if r != 0 and (r < 0) != (b < 0):
            r += b
        return fix_int(r)
    if op == "Pow":
        return fix_int(_pow(float(a), float(b)))
    raise Unsupported(op)

def u32(x):
    return int(x) & 0xFFFFFFFF

def _bit(name):
    def band(*a):
        r = 0xFFFFFFFF
        for x in a:
            r &= u32(x)
        return r

    def bor(*a):
        r = 0
        for x in a:
            r |= u32(x)
        return r

    def bxor(*a):
        r = 0
        for x in a:
            r ^= u32(x)
        return r

    def lshift(x, n):
        n = int(n)
        return 0 if abs(n) >= 32 else (u32(x) << n) & 0xFFFFFFFF if n >= 0 else u32(x) >> -n

    def rshift(x, n):
        n = int(n)
        return 0 if abs(n) >= 32 else u32(x) >> n if n >= 0 else (u32(x) << -n) & 0xFFFFFFFF

    def arshift(x, n):
        x, n = u32(x), int(n)
        if x & 0x80000000:
            x -= 1 << 32
        return u32(x >> min(n, 31)) if n >= 0 else lshift(x, -n)

    def lrotate(x, n):
        x, n = u32(x), int(n) % 32
        return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF

    def rrotate(x, n):
        return lrotate(x, -int(n))

    def bnot(x):
        return (~u32(x)) & 0xFFFFFFFF

    def extract(x, f, w=1):
        return (u32(x) >> int(f)) & ((1 << int(w)) - 1)

    def replace(x, v, f, w=1):
        m = ((1 << int(w)) - 1) << int(f)
        return (u32(x) & ~m | ((u32(v) << int(f)) & m)) & 0xFFFFFFFF

    def btest(*a):
        return band(*a) != 0

    def countlz(x):
        x = u32(x)
        return 32 - x.bit_length()

    def countrz(x):
        x = u32(x)
        return 32 if x == 0 else (x & -x).bit_length() - 1

    return locals()[name]

BIT32 = ["band", "bor", "bxor", "bnot", "lshift", "rshift", "arshift", "lrotate", "rrotate",
         "extract", "replace", "btest", "countlz", "countrz"]

def _buf_fns():
    fmt = {"i8": "<b", "u8": "<B", "i16": "<h", "u16": "<H", "i32": "<i", "u32": "<I", "f32": "<f", "f64": "<d"}
    out = {}
    for k, f in fmt.items():
        size = struct.calcsize(f)

        def rd(b, off, f=f, size=size):
            return fix_int(struct.unpack_from(f, b.data, int(off))[0])

        def wr(b, off, v, f=f, k=k):
            if k.startswith(("u", "i")):
                bits = struct.calcsize(f) * 8
                v = int(v) & ((1 << bits) - 1)
                if k.startswith("i") and v >= 1 << (bits - 1):
                    v -= 1 << bits
            struct.pack_into(f, b.data, int(off), v)
        out["buffer.read" + k] = rd
        out["buffer.write" + k] = wr
    out["buffer.len"] = lambda b: len(b.data)
    out["buffer.tostring"] = lambda b: bytes(b.data)
    out["buffer.fromstring"] = lambda s: Buf(s)
    out["buffer.create"] = lambda n: Buf(bytes(int(n)))
    out["buffer.readstring"] = lambda b, o, n: bytes(b.data[int(o):int(o) + int(n)])
    return out

def _str_byte(s, i=1, j=None):
    n = len(s)
    i = int(i)
    j = i if j is None else int(j)
    if i < 0:
        i += n + 1
    if j < 0:
        j += n + 1
    i = max(i, 1)
    j = min(j, n)
    return Multi(list(s[i - 1:j]))

def _str_sub(s, i=1, j=-1):
    n = len(s)
    i, j = int(i), int(j)
    if i < 0:
        i = max(n + i + 1, 1)
    elif i == 0:
        i = 1
    if j < 0:
        j = n + j + 1
    elif j > n:
        j = n
    return s[i - 1:j] if i <= j else b""

CONCRETE = {"string.byte": _str_byte, "string.sub": _str_sub, "string.len": lambda s: len(s),
            "string.char": lambda *a: bytes(int(x) for x in a),
            "string.rep": lambda s, n, sep=b"": sep.join([s] * int(n)),
            "utf8.nfdnormalize": lambda s: unicodedata.normalize("NFD", s.decode("utf-8")).encode("utf-8"),
            "utf8.nfcnormalize": lambda s: unicodedata.normalize("NFC", s.decode("utf-8")).encode("utf-8"),
            "math.floor": lambda x: fix_int(math.floor(x)), "math.ceil": lambda x: fix_int(math.ceil(x)),
            "math.abs": lambda x: abs(x), "math.max": lambda *a: max(a), "math.min": lambda *a: min(a),
            "tonumber": lambda x, b=None: lua_num(x) if b is None else int(x.decode(), int(b))}
for _n in BIT32:
    CONCRETE["bit32." + _n] = _bit(_n)
CONCRETE.update(_buf_fns())

def _f32(x):
    return struct.unpack("<f", struct.pack("<f", float(x)))[0]

def _i32_round(x):
    xf = float(x)
    return int(math.floor(xf + 0.5)) if xf >= 0 else int(math.ceil(xf - 0.5))

def _udim_new(s=0, o=0):
    return {b"__type": "UDim", b"Scale": fix_int(_f32(s)), b"Offset": _i32_round(o)}

def _udim2_new(a=0, b=0, c=0, d=0):
    if isinstance(a, dict) and a.get(b"__type") == "UDim":
        ux = a
        uy = b if (isinstance(b, dict) and b.get(b"__type") == "UDim") else _udim_new(0, 0)
    else:
        ux = _udim_new(a, b)
        uy = _udim_new(c, d)
    return {b"__type": "UDim2", b"X": ux, b"Y": uy, b"Width": ux, b"Height": uy}

def _udim2_fromScale(xs=0, ys=0):
    return _udim2_new(xs, 0, ys, 0)

def _udim2_fromOffset(xo=0, yo=0):
    return _udim2_new(0, xo, 0, yo)

def _vec2_new(x=0, y=0):
    fx, fy = fix_int(_f32(x)), fix_int(_f32(y))
    mag = fix_int(math.hypot(fx, fy))
    return {b"__type": "Vector2", b"X": fx, b"Y": fy, b"x": fx, b"y": fy, b"Magnitude": mag}

def _p2d_cp_new(pos=None, left=None, right=None):
    z = _udim2_new(0, 0, 0, 0)
    return {
        b"__type": "Path2DControlPoint",
        b"Position": pos if isinstance(pos, dict) else z,
        b"LeftTangent": left if isinstance(left, dict) else z,
        b"RightTangent": right if isinstance(right, dict) else z,
    }

def _instance_new(cls, parent=None):
    z = _udim2_new(0, 0, 0, 0)
    return {b"__type": "Instance", b"ClassName": cls, b"Parent": parent, b"Size": z, b"Position": z, b"_pts": ()}

def _p2d_resolve(u, W, H):
    ux, uy = u[b"X"], u[b"Y"]
    return _f32(_f32(ux[b"Scale"] * W) + ux[b"Offset"]), _f32(_f32(uy[b"Scale"] * H) + uy[b"Offset"])

def _p2d_coeffs(s):
    n = len(s) // 2
    x0, y0 = s[0], s[1]
    c = {"n": n, "x0": x0, "y0": y0}
    if n == 2:
        c["c1x"], c["c1y"] = _f32(s[2] - x0), _f32(s[3] - y0)
    elif n == 3:
        x1, y1, x2, y2 = s[2], s[3], s[4], s[5]
        c["c1x"], c["c1y"] = _f32(_f32(x1 - x0) * 2), _f32(_f32(y1 - y0) * 2)
        c["c2x"], c["c2y"] = _f32(_f32(x0 - _f32(x1 * 2)) + x2), _f32(_f32(y0 - _f32(y1 * 2)) + y2)
    else:
        x1, y1, x2, y2, x3, y3 = s[2], s[3], s[4], s[5], s[6], s[7]
        c["c1x"], c["c1y"] = _f32(_f32(x1 - x0) * 3), _f32(_f32(y1 - y0) * 3)
        c["c2x"] = _f32(_f32(_f32(x0 - _f32(x1 * 2)) + x2) * 3)
        c["c2y"] = _f32(_f32(_f32(y0 - _f32(y1 * 2)) + y2) * 3)
        c["c3x"] = _f32(_f32(_f32(x3 - x0) + _f32(x1 * 3)) - _f32(x2 * 3))
        c["c3y"] = _f32(_f32(_f32(y3 - y0) + _f32(y1 * 3)) - _f32(y2 * 3))
    return c

def _p2d_eval(c, u):
    if c["n"] == 2:
        return _f32(c["x0"] + _f32(c["c1x"] * u)), _f32(c["y0"] + _f32(c["c1y"] * u))
    if c["n"] == 3:
        return (
            _f32(c["x0"] + _f32(_f32(c["c1x"] + _f32(c["c2x"] * u)) * u)),
            _f32(c["y0"] + _f32(_f32(c["c1y"] + _f32(c["c2y"] * u)) * u)),
        )
    ix, iy = _f32(c["c2x"] + _f32(c["c3x"] * u)), _f32(c["c2y"] + _f32(c["c3y"] * u))
    return (
        _f32(c["x0"] + _f32(_f32(c["c1x"] + _f32(ix * u)) * u)),
        _f32(c["y0"] + _f32(_f32(c["c1y"] + _f32(iy * u)) * u)),
    )

def _p2d_tangent(c, u):
    if c["n"] == 2:
        return c["c1x"], c["c1y"]
    if c["n"] == 3:
        k = _f32(u * 2)
        return _f32(c["c1x"] + _f32(c["c2x"] * k)), _f32(c["c1y"] + _f32(c["c2y"] * k))
    k = _f32(3 * u)
    return (
        _f32(c["c1x"] + _f32(u * _f32(_f32(c["c2x"] * 2) + _f32(c["c3x"] * k)))),
        _f32(c["c1y"] + _f32(u * _f32(_f32(c["c2y"] * 2) + _f32(c["c3y"] * k)))),
    )

def _p2d_dist(ax, ay, bx, by):
    dx, dy = _f32(bx - ax), _f32(by - ay)
    return _f32(math.sqrt(_f32(_f32(dx * dx) + _f32(dy * dy))))

def _p2d_eval0(c, u):
    if c["n"] == 2:
        return _f32(c["c1x"] * u), _f32(c["c1y"] * u)
    if c["n"] == 3:
        return _f32(_f32(c["c1x"] + _f32(c["c2x"] * u)) * u), _f32(_f32(c["c1y"] + _f32(c["c2y"] * u)) * u)
    ix, iy = _f32(c["c2x"] + _f32(c["c3x"] * u)), _f32(c["c2y"] + _f32(c["c3y"] * u))
    return _f32(_f32(c["c1x"] + _f32(ix * u)) * u), _f32(_f32(c["c1y"] + _f32(iy * u)) * u)

_P2D_TOL = _f32(1e-5)
_P2D_SIXTH = _f32(1.0 / 6.0)

def _p2d_seglen(c):
    def rec(t0, t1, x0, y0, x1, y1, depth):
        tm = _f32(_f32(t0 + t1) * 0.5)
        xm, ym = _p2d_eval0(c, tm)
        a = _p2d_dist(x0, y0, x1, y1)
        b = _f32(_p2d_dist(x0, y0, xm, ym) + _p2d_dist(xm, ym, x1, y1))
        if depth >= 30 or _f32(b - a) < _P2D_TOL:
            return b
        return _f32(rec(t0, tm, x0, y0, xm, ym, depth + 1) + rec(tm, t1, xm, ym, x1, y1, depth + 1))
    x0, y0 = _p2d_eval0(c, 0)
    x1, y1 = _p2d_eval0(c, 1)
    return rec(0, 1, x0, y0, x1, y1, 0)

def _p2d_arcU(c, s):
    d2x, d2y = _f32(c["c2x"] * 2), _f32(c["c2y"] * 2)
    d3x, d3y = (_f32(c["c3x"] * 3), _f32(c["c3y"] * 3)) if c["n"] == 4 else (0, 0)
    def inv(u):
        if c["n"] == 3:
            dx, dy = _f32(c["c1x"] + _f32(d2x * u)), _f32(c["c1y"] + _f32(d2y * u))
        else:
            dx = _f32(c["c1x"] + _f32(u * _f32(d2x + _f32(u * d3x))))
            dy = _f32(c["c1y"] + _f32(u * _f32(d2y + _f32(u * d3y))))
        return math.sqrt(_f32(_f32(dx * dx) + _f32(dy * dy)))
    h = _f32(s / 32)
    u = 0
    for _ in range(32):
        k1 = _f32(h / _f32(inv(u)))
        k2 = _f32(h / _f32(inv(_f32(u + _f32(k1 * 0.5)))))
        k3 = _f32(h / _f32(inv(_f32(u + _f32(k2 * 0.5)))))
        k4 = _f32(h / _f32(inv(_f32(u + k3))))
        u = _f32(u + _f32(_f32(_f32(k1 + _f32(2 * _f32(k2 + k3))) + k4) * _P2D_SIXTH))
    return u

def _p2d_segments(p2d):
    if not isinstance(p2d, dict):
        return None
    parent = p2d.get(b"Parent")
    sz = parent.get(b"Size") if isinstance(parent, dict) else None
    if not isinstance(sz, dict):
        return None
    ux, uy = sz[b"X"], sz[b"Y"]
    if ux[b"Scale"] != 0 or uy[b"Scale"] != 0:
        return None
    W, H = ux[b"Offset"], uy[b"Offset"]
    raw_pts = p2d.get(b"_pts")
    if isinstance(raw_pts, dict):
        cps = []
        i = 1
        while i in raw_pts:
            cps.append(raw_pts[i])
            i += 1
    elif isinstance(raw_pts, (list, tuple)):
        cps = list(raw_pts)
    else:
        return None
    if len(cps) < 2:
        return None
    pts = []
    for cp in cps:
        if not isinstance(cp, dict) or cp.get(b"__type") != "Path2DControlPoint":
            return None
        px, py = _p2d_resolve(cp[b"Position"], W, H)
        lx, ly = _p2d_resolve(cp[b"LeftTangent"], W, H)
        rx, ry = _p2d_resolve(cp[b"RightTangent"], W, H)
        pts.append((px, py, lx, ly, rx, ry))
    segs = []
    for i in range(len(pts) - 1):
        a, b = pts[i], pts[i + 1]
        s = [a[0], a[1]]
        if a[4] != 0 or a[5] != 0:
            s.extend([_f32(a[0] + a[4]), _f32(a[1] + a[5])])
        if b[2] != 0 or b[3] != 0:
            s.extend([_f32(b[0] + b[2]), _f32(b[1] + b[3])])
        s.extend([b[0], b[1]])
        c = _p2d_coeffs(s)
        c["len"] = _p2d_seglen(c)
        segs.append(c)
    return segs, W, H

def _p2d_length(p2d):
    res = _p2d_segments(p2d)
    if not res:
        raise ValueError("Path2D not ready")
    segs, _, _ = res
    t = 0
    for c in segs:
        t = _f32(t + c["len"])
    return fix_int(t)

def _p2d_locate(segs, t):
    t = _f32(t)
    t = 0 if t < 0 else (1 if t > 1 else t)
    n = len(segs)
    x = _f32(t * n)
    k = min(int(math.floor(x)), n - 1)
    return segs[k], _f32(x - k)

def _p2d_locate_arc(segs, t):
    t = _f32(t)
    t = 0 if t < 0 else (1 if t > 1 else t)
    L = 0
    for c in segs:
        L = _f32(L + c["len"])
    s = _f32(t * L)
    for c in segs:
        if s <= c["len"]:
            if c["n"] == 2:
                return c, _f32(s / c["len"])
            return c, _p2d_arcU(c, s)
        s = _f32(s - c["len"])
    return segs[0], 0

def _p2d_pos(p2d, t, arc=False):
    res = _p2d_segments(p2d)
    if not res:
        raise ValueError("Path2D not ready")
    segs, W, H = res
    c, u = _p2d_locate_arc(segs, t) if arc else _p2d_locate(segs, t)
    x, y = _p2d_eval(c, u)
    return _udim2_new(_f32(x / W), 0, _f32(y / H), 0)

def _p2d_tan(p2d, t, arc=False):
    res = _p2d_segments(p2d)
    if not res:
        raise ValueError("Path2D not ready")
    segs, _, _ = res
    c, u = _p2d_locate_arc(segs, t) if arc else _p2d_locate(segs, t)
    x, y = _p2d_tangent(c, u)
    return _vec2_new(x, y)

def _pcg_word(st):
    old = st
    st = (st * 6364136223846793005 + 105) & 0xFFFFFFFFFFFFFFFF
    xorshifted = (((old >> 18) ^ old) >> 27) & 0xFFFFFFFF
    rot = (old >> 59) & 31
    w = ((xorshifted >> rot) | (xorshifted << ((-rot) & 31))) & 0xFFFFFFFF
    return st, w

def _random_new(seed=0):
    if seed != seed:
        v = 0x8000000000000000
    elif isinstance(seed, (int, float)) and -9007199254740992 < seed < 9007199254740992:
        v = int(math.floor(float(seed))) & 0xFFFFFFFFFFFFFFFF
    else:
        v = 0
    st = (105 + v) & 0xFFFFFFFFFFFFFFFF
    st = (st * 6364136223846793005 + 105) & 0xFFFFFFFFFFFFFFFF
    return {b"__type": "Random", b"_st": st}

def _random_next_number(rng, a=None, b=None):
    st = rng[b"_st"]
    st, lo = _pcg_word(st)
    st, hi = _pcg_word(st)
    u = hi * (2.0 ** -32) + lo * (2.0 ** -64)
    if a is not None and b is not None:
        fa, fb = float(a), float(b)
        if fa > fb:
            fa, fb = fb, fa
        u = fa + (fb - fa) * u
    return st, fix_int(u)

def _random_next_integer(rng, a, b):
    st = rng[b"_st"]
    ia, ib = int(math.floor(float(a))), int(math.floor(float(b)))
    if ia > ib:
        ia, ib = ib, ia
    span = ib - ia + 1
    if span <= 4294967294:
        st, w = _pcg_word(st)
        return st, ia + ((w * span) >> 32)
    st, lo = _pcg_word(st)
    st, hi = _pcg_word(st)
    u64 = (hi << 32) | lo
    return st, ia + (((u64 * (span & 0xFFFFFFFFFFFFFFFF)) >> 64) & 0xFFFFFFFFFFFFFFFF)

def _lua_type(v):
    if v is None:
        return b"nil"
    if isinstance(v, bool):
        return b"boolean"
    if isinstance(v, (int, float)):
        return b"number"
    if isinstance(v, bytes):
        return b"string"
    if isinstance(v, (dict, LTable)):
        return b"table"
    raise ValueError("unknown type")

def _lua_typeof(v):
    if isinstance(v, dict) and b"__type" in v:
        t = v[b"__type"]
        return t.encode() if isinstance(t, str) else t
    return _lua_type(v)

FACT_CONCRETE = dict(CONCRETE)
FACT_CONCRETE.update({
    "type": _lua_type,
    "typeof": _lua_typeof,
    "UDim.new": _udim_new,
    "UDim2.new": _udim2_new,
    "UDim2.fromScale": _udim2_fromScale,
    "UDim2.fromOffset": _udim2_fromOffset,
    "Vector2.new": _vec2_new,
    "Path2DControlPoint.new": _p2d_cp_new,
    "Instance.new": _instance_new,
    "Path2D.GetLength": _p2d_length,
    "Path2D.GetPositionOnCurve": lambda p, t: _p2d_pos(p, t, False),
    "Path2D.GetPositionOnCurveArcLength": lambda p, t: _p2d_pos(p, t, True),
    "Path2D.GetTangentOnCurve": lambda p, t: _p2d_tan(p, t, False),
    "Path2D.GetTangentOnCurveArcLength": lambda p, t: _p2d_tan(p, t, True),
    "Random.new": _random_new,
    "Random.Clone": lambda r: {b"__type": "Random", b"_st": r[b"_st"]},
})

_SCOPE_MISSING = object()

class Scope:
    """Local variables keyed by declaration location (luau-ast)."""
    __slots__ = ("vars", "parent")

    def __init__(self, parent=None):
        self.vars = {}
        self.parent = parent

    def lookup(self, key):
        s = self
        while s is not None:
            if key in s.vars:
                return s
            s = s.parent
        return None

    def get(self, key, default=_SCOPE_MISSING):
        s = self
        while s is not None:
            v = s.vars.get(key, _SCOPE_MISSING)
            if v is not _SCOPE_MISSING:
                return v
            s = s.parent
        return default

# ---- symbolic numeric-for: range effects of VM handler loops -------------
# A handler loop such as `for i=1,packed.n do dst[base+i-1]=packed[i] end`
# or `for i=start,start+count-1 do dst[i]=src[off+counter]; counter+=1 end`
# cannot be unrolled (the trip count is a multret/vararg tail length), but
# its whole effect is a slice splice into a packed list plus the counter's
# final value.  Interp._symbolic_numeric_for proves that shape structurally
# (affine indices, trip count equal to the source slice length) instead of
# dropping the loop or leaving the block unlifted.  The start may itself be
# symbolic affine when its atoms cancel in the trip count and in the first
# read/write positions (e.g. `dst[i-start+base]`), and the step may be any
# nonzero integer when the span identity below proves the trip count and
# the index slope over trips is still exactly 1.  Anything unproven falls
# back to Unsupported (v15 has no plumbing skip: an unproven loop
# stays unlifted rather than silently dropping its effect).

def _atom_key(v):
    """Identity of a symbolic leaf for affine arithmetic, or None."""
    if isinstance(v, TailCount):
        t = v.tail
        return ("tail", type(t).__name__, getattr(t, "t", None),
                getattr(t, "start", 1))
    if isinstance(v, Reg):
        return ("reg", v.n)
    if isinstance(v, Pseudo):
        return ("pseudo", v.name, v.depth)
    if isinstance(v, TempVal):
        return ("temp", v.t, v.i)
    if isinstance(v, Vararg):
        return ("vararg", v.i)
    if isinstance(v, Global):
        return ("global", v.name)
    if isinstance(v, Upval):
        return ("upval", v.idx if isinstance(v.idx, (int, str)) else repr(v.idx))
    if isinstance(v, Index):
        # a table read used as a bound (`for i=1,t.n do ...`): the same
        # symbolic read on both sides is the same snapshot value, so it
        # may cancel in the trip count / first position like any atom.
        # Sign stays unknown, so _affine_nonneg still rejects a count
        # that merely contains it.
        obj = _atom_key(v.obj)
        key = _atom_key(v.key)
        if key is None and isinstance(v.key, Const) and \
                isinstance(v.key.v, (int, str, bytes)):
            key = ("const", v.key.v)
        if key is None and isinstance(v.key, (int, str, bytes)):
            key = ("const", v.key)
        if obj is not None and key is not None:
            return ("index", obj, key)
        return None
    if type(v).__name__ in ("Missing", "NilIndex", "UnresolvedUpvalue"):
        # an undecoded constant bound: identical slots cancel; the
        # value itself (and its sign) stays unknown.  Duck-typed to
        # avoid importing ir.Missing here (circular).
        return ("missing", repr(getattr(v, "slot", None)))
    return None


def _affine_value(v):
    """(atoms, const) affine form of a bound/count value, or None.

    atoms maps _atom_key -> coefficient.  Only Add/Sub/Mul-by-constant and
    unary minus over known leaves are affine; everything else is unproven.
    """
    if isinstance(v, bool):
        return None
    if isinstance(v, (int, float)):
        return ({}, v) if float(v).is_integer() else None
    if isinstance(v, Const):
        return _affine_value(v.v)
    if isinstance(v, Bin) and v.op in ("Add", "Sub"):
        left, right = _affine_value(v.a), _affine_value(v.b)
        if left is None or right is None:
            return None
        sign = 1 if v.op == "Add" else -1
        atoms = dict(left[0])
        for k, coef in right[0].items():
            atoms[k] = atoms.get(k, 0) + sign * coef
            if atoms[k] == 0:
                del atoms[k]
        return atoms, left[1] + sign * right[1]
    if isinstance(v, Bin) and v.op == "Mul":
        left, right = _affine_value(v.a), _affine_value(v.b)
        if left is None or right is None:
            return None
        if not left[0]:
            atoms, const = right
            return ({k: c * left[1] for k, c in atoms.items() if c * left[1]},
                    const * left[1])
        if not right[0]:
            atoms, const = left
            return ({k: c * right[1] for k, c in atoms.items() if c * right[1]},
                    const * right[1])
        return None
    if isinstance(v, Un) and v.op == "Minus":
        inner = _affine_value(v.a)
        if inner is None:
            return None
        return {k: -c for k, c in inner[0].items()}, -inner[1]
    key = _atom_key(v)
    return ({key: 1}, 0) if key is not None else None


def _affine_nonneg(form):
    """True when an affine form is provably >= 0 (tail lengths are >= 0;
    other atoms have unknown sign)."""
    return form is not None and form[1] >= 0 and all(
        k[0] == "tail" and c >= 0 for k, c in form[0].items())


def _affine_leq_const(form, bound):
    """True when an affine form is provably <= bound."""
    return form is not None and form[1] <= bound and all(
        k[0] == "tail" and c <= 0 for k, c in form[0].items())


def _affine_sub(left, right):
    atoms = dict(left[0])
    for k, coef in right[0].items():
        atoms[k] = atoms.get(k, 0) - coef
        if atoms[k] == 0:
            del atoms[k]
    return atoms, left[1] - right[1]


def _atom_exprs(v, out):
    """Collect one representative expression per atom key in a value."""
    if isinstance(v, Const):
        _atom_exprs(v.v, out)
    elif isinstance(v, Bin) and v.op in ("Add", "Sub", "Mul"):
        _atom_exprs(v.a, out)
        _atom_exprs(v.b, out)
    elif isinstance(v, Un) and v.op == "Minus":
        _atom_exprs(v.a, out)
    else:
        key = _atom_key(v)
        if key is not None:
            out.setdefault(key, v)


def _unwrap_group(node):
    while isinstance(node, dict) and node.get("type") == "AstExprGroup":
        node = node["expr"]
    return node


class Interp:
    """Evaluates AST nodes. Hooks for the VM-specific parts:
      special[decl_key] -> "sink" (reads nil, writes ignored) or
                           ("pseudo", name) (for-loop state, see devirt)
      emit(stmt)        -> IR statement sink
      new_temp()        -> temp id for a materialized call
    """

    def __init__(self, lifter):
        self.L = lifter
        self.decisions = []
        self.dpos = 0
        self.dlog = []
        self.seen = {}
        self.steps = 0

    def decide(self, cond):
        if self.dpos < len(self.decisions):
            d = self.decisions[self.dpos]
        else:
            d = True
            self.decisions.append(d)
        self.dlog.append((self.dpos, len(self.L.out), cond, d))
        self.dpos += 1
        return d

    def cond_true(self, v):
        if is_sym(v):

            base, neg = v, False
            while isinstance(base, Un) and base.op == "Not":
                base, neg = base.a, not neg
            hit = self.seen.get(id(base))
            if hit is not None and hit[0] is base:
                return hit[1] != neg
            self.L.check_decision(v)
            d = self.decide(v)
            self.seen[id(base)] = (base, d != neg)
            return d
        if isinstance(v, (SymList, Multi, RegFile, EnvTable, UpContainer)):
            return True
        return truthy(v)

    def getvar(self, scope, local):
        key = local["location"]
        sp = self.L.special.get(key)
        if sp is not None:
            return self.L.special_get(sp, self)
        # Scope.get inlined: one call frame less on every variable read
        s = scope
        while s is not None:
            v = s.vars.get(key, _SCOPE_MISSING)
            if v is not _SCOPE_MISSING:
                return v
            s = s.parent
        # captured VM state: a free name of a VM closure reached through a
        # helper called with a fresh scope has no chain to the maker's env,
        # but the capture recorded the value the real run saw (by name)
        fb = getattr(self.L, "cap_fallback", None)
        if fb:
            try:
                return fb[local["name"]]
            except KeyError:
                pass
        raise Unsupported("unbound local %s@%s" % (local["name"], key))

    def setvar(self, scope, local, v):
        key = local["location"]
        sp = self.L.special.get(key)
        if sp is not None:
            self.L.special_set(sp, v, self)
            return
        s = scope.lookup(key)
        if s is None:
            scope.vars[key] = v
            return
        s.vars[key] = v

    def exec_block(self, stmts, scope):
        for st in stmts:
            self.exec_stmt(st, scope)

    def _affine_ast(self, node, scope, var_loc, counter_loc):
        """(coef_var, coef_counter, atoms, const) for an index expression,
        or None.

        The loop variable and the counter get their own coefficients;
        every other local must hold an affine value (concrete or symbolic),
        whose atoms the caller requires to cancel in the first position.
        Calls and non-affine operands make the index unproven."""
        node = _unwrap_group(node)
        t = node.get("type")
        if t == "AstExprConstantNumber":
            v = node["value"]
            return (0, 0, {}, int(v)) if float(v).is_integer() else None
        if t == "AstExprLocal":
            loc = node["local"]["location"]
            if loc == var_loc:
                return (1, 0, {}, 0)
            if counter_loc is not None and loc == counter_loc:
                return (0, 1, {}, 0)
            # A special local is a live read, not a snapshot: if it aliases
            # the loop variable's or counter's cell, its value changes per
            # trip and the atom would not be constant over the loop.
            sp = self.L.special.get(loc)
            if isinstance(sp, tuple) and sp in (
                    self.L.special.get(var_loc),
                    self.L.special.get(counter_loc)
                    if counter_loc is not None else None):
                return None
            try:
                v = self.getvar(scope, node["local"])
            except Unsupported:
                return None
            form = _affine_value(v)
            return (0, 0, dict(form[0]), form[1]) if form is not None else None
        if t == "AstExprUnary" and node.get("op") == "Minus":
            inner = self._affine_ast(node["expr"], scope, var_loc, counter_loc)
            if inner is None:
                return None
            return (-inner[0], -inner[1],
                    {k: -c for k, c in inner[2].items()}, -inner[3])
        if t == "AstExprBinary" and node.get("op") in ("Add", "Sub", "Mul"):
            left = self._affine_ast(node["left"], scope, var_loc, counter_loc)
            right = self._affine_ast(node["right"], scope, var_loc, counter_loc)
            if left is None or right is None:
                return None
            if node["op"] in ("Add", "Sub"):
                sign = 1 if node["op"] == "Add" else -1
                atoms = dict(left[2])
                for k, coef in right[2].items():
                    atoms[k] = atoms.get(k, 0) + sign * coef
                    if atoms[k] == 0:
                        del atoms[k]
                return (left[0] + sign * right[0],
                        left[1] + sign * right[1], atoms,
                        left[3] + sign * right[3])
            # Mul: only scaling by a pure constant (no var/counter/atoms);
            # a product of two symbolic factors is not affine.
            for const_side, other in ((left, right), (right, left)):
                if const_side[0] == const_side[1] == 0 and not const_side[2]:
                    k = const_side[3]
                    return (other[0] * k, other[1] * k,
                            {key: c * k for key, c in other[2].items()
                             if c * k},
                            other[3] * k)
        return None

    def _counter_increment(self, st, scope):
        """(local descriptor, step) for `counter += k` / `counter =
        counter + k` with a concrete nonzero k, else None."""
        def const_int(node):
            node = _unwrap_group(node)
            if node.get("type") != "AstExprConstantNumber":
                return None
            v = node["value"]
            return int(v) if float(v).is_integer() and v != 0 else None

        if st.get("type") == "AstStatCompoundAssign" and st.get("op") in ("Add", "Sub"):
            var = _unwrap_group(st["var"])
            k = const_int(st["value"])
            if var.get("type") == "AstExprLocal" and k is not None:
                return var["local"], k if st["op"] == "Add" else -k
            return None
        if st.get("type") == "AstStatAssign" and len(st.get("vars", [])) == 1 \
                and len(st.get("values", [])) == 1:
            var = _unwrap_group(st["vars"][0])
            value = _unwrap_group(st["values"][0])
            if var.get("type") != "AstExprLocal" or \
                    value.get("type") != "AstExprBinary":
                return None
            loc = var["local"]["location"]
            left, right = _unwrap_group(value["left"]), _unwrap_group(value["right"])
            def is_counter(n):
                return n.get("type") == "AstExprLocal" and \
                    n["local"]["location"] == loc
            if value.get("op") == "Add" and is_counter(left) and const_int(right):
                return var["local"], const_int(right)
            if value.get("op") == "Add" and is_counter(right) and const_int(left):
                return var["local"], const_int(left)
            if value.get("op") == "Sub" and is_counter(left) and const_int(right):
                return var["local"], -const_int(right)
        return None

    def _symbolic_numeric_for(self, st, scope, start, end, step):
        """Execute a symbolic-bound numeric for as its proven range effect.

        Handles, for a nonzero integer step and affine start/end: an
        optional counter increment plus one indexed store into a packed
        list -- either a copy `dst[affine(i/counter)] =
        src[affine(i/counter)]` whose trip count is exactly the source
        slice length, or a nil clear covering the destination tail -- and
        counter-only loops.  The proof obligations are: the trip count
        `count` below is provably >= 0, the first read/write positions
        reduce to concrete integers (atoms from the start, the counter's
        initial value and other locals cancel exactly), and each position
        advances by exactly 1 per trip (so a step other than 1 needs a
        negated loop variable or a compensating counter in the index).
        Returns False (without mutating anything) for every unproven
        shape."""
        def reject(reason):
            # Diagnostic census (like the walk error census): which proof
            # obligation a symbolic numeric-for failed, so the next
            # extension targets a measured shape, not a guess.  Recording
            # only; the loop still falls through unproven, unmutated.
            census = getattr(self.L, "numeric_for_rejects", None)
            if census is None:
                census = self.L.numeric_for_rejects = {}
            census[reason] = census.get(reason, 0) + 1
            return False

        if isinstance(step, Const):
            step = step.v
        if isinstance(step, bool) or not isinstance(step, (int, float)) \
                or not float(step).is_integer() or step == 0:
            return reject('step-not-concrete-int')
        step = int(step)
        start_form = _affine_value(start)
        end_form = _affine_value(end)
        if start_form is None or end_form is None:
            return reject('bounds-not-affine')
        # Trips are floor(span/|step|)+1 for span >= 0 and 0 for span < 0,
        # where span is end-start (step > 0) or start-end (step < 0).  That
        # equals an affine `count` exactly when span == |step|*(count-1)
        # as an affine identity and count >= 0 (checked below; count == 0
        # gives span == -|step|, i.e. zero trips).  So every coefficient
        # and the constant of span must be divisible by |step|; a span
        # like 2*tail+1 with step 2 has a floor the splice cannot prove.
        span = _affine_sub(end_form, start_form) if step > 0 \
            else _affine_sub(start_form, end_form)
        divisor = abs(step)
        if span[1] % divisor or any(c % divisor for c in span[0].values()):
            return reject('span-not-divisible')
        count = ({k: int(c // divisor) for k, c in span[0].items() if c},
                 int(span[1] // divisor) + 1)
        body = st["body"]["body"]
        if not 1 <= len(body) <= 2:
            return reject('body-size')
        counter = None       # (descriptor, step, before_store)
        store = None
        for pos, stmt in enumerate(body):
            inc = self._counter_increment(stmt, scope)
            if inc is not None and counter is None:
                counter = (inc[0], inc[1], store is None)
            elif stmt.get("type") == "AstStatAssign" and store is None and \
                    len(stmt.get("vars", [])) == 1 and len(stmt.get("values", [])) == 1:
                store = stmt
            else:
                return reject('body-shape')
        var_loc = st["var"]["location"]
        counter_loc = counter[0]["location"] if counter else None
        if counter_loc == var_loc:
            return reject('counter-is-loop-var')
        counter_init = None
        if counter is not None:
            try:
                counter_init = self.getvar(scope, counter[0])
            except Unsupported:
                return reject('counter-unbound')
            if isinstance(counter_init, Const):
                counter_init = counter_init.v
            if not (type(counter_init) is int or is_sym(counter_init)):
                return reject('counter-init-type')
        counter_init_form = _affine_value(counter_init) \
            if counter is not None else None
        count_reps = {}
        if counter is not None and step != 1:
            for bound in (start, end):
                _atom_exprs(bound, count_reps)
            if any(k not in count_reps for k in count[0]):
                return False

        def counter_final():
            """Counter value after `count` trips (count >= 0 is proven by
            the caller, so the loop never runs a negative number of
            times).  Computed before any mutation, so a failure here
            leaves state untouched."""
            if step == 1:
                trips = self.binop("Add", self.binop("Sub", end, start), 1)
            else:
                # Rebuild count from its affine form; (end-start)/step+1
                # would be exact too but not affine-recognizable later.
                trips = count[1]
                for key, coef in count[0].items():
                    term = count_reps[key] if coef == 1 else \
                        self.binop("Mul", coef, count_reps[key])
                    trips = self.binop("Add", trips, term)
            delta = trips if counter[1] == 1 else \
                self.binop("Mul", Const(counter[1]), trips)
            return self.binop("Add", counter_init, delta)

        def finish_counter(final):
            if counter is not None:
                self.setvar(scope, counter[0], final)

        if store is None:
            if counter is None or not _affine_nonneg(count):
                return reject('counter-only-count-sign')
            finish_counter(counter_final())
            return True

        target = _unwrap_group(store["vars"][0])
        value = _unwrap_group(store["values"][0])
        if target.get("type") != "AstExprIndexExpr":
            return reject('store-target-not-index')
        dst_base = _unwrap_group(target["expr"])
        if dst_base.get("type") != "AstExprLocal":
            return reject('dst-base-not-local')
        try:
            dst = self.eval(dst_base, scope)
        except Unsupported:
            return reject('dst-unbound')
        if not isinstance(dst, (SymList, RegFile)):
            return reject('dst-not-symlist:' + type(dst).__name__)

        def index_at_first(node):
            """(slope per trip, first position) of an affine index.

            The first position substitutes i=start and the counter's value
            at the store; it must reduce to a concrete integer, i.e. atoms
            from the start, the counter's initial value and other locals
            must cancel exactly (index like `i-start+base`)."""
            form = self._affine_ast(node, scope, var_loc, counter_loc)
            if form is None:
                return None
            coef_var, coef_counter, atoms, const = form
            slope = coef_var * step
            first_atoms = dict(atoms)
            first_const = const

            def add_form(coef, bound_form):
                nonlocal first_const
                if not coef:
                    return True
                if bound_form is None:
                    return False
                for k, c in bound_form[0].items():
                    first_atoms[k] = first_atoms.get(k, 0) + coef * c
                    if first_atoms[k] == 0:
                        del first_atoms[k]
                first_const += coef * bound_form[1]
                return True

            if not add_form(coef_var, start_form):
                return None
            if coef_counter:
                if counter is None:
                    return None
                slope += coef_counter * counter[1]
                at_first = counter_init_form
                if at_first is not None and counter[2]:
                    at_first = (at_first[0], at_first[1] + counter[1])
                if not add_form(coef_counter, at_first):
                    return None
            if first_atoms or not float(first_const).is_integer():
                return None
            return slope, int(first_const)

        dst_index = index_at_first(target["index"])
        if dst_index is None or dst_index[0] != 1 or dst_index[1] < 1:
            return reject('dst-index-slope-or-first')
        d0 = dst_index[1]
        if isinstance(dst, RegFile):
            return self._regfile_numeric_for(
                value, scope, var_loc, counter_loc, counter, d0, count,
                counter_final, finish_counter, index_at_first, reject)
        dst_count = _affine_value(dst.count_expr())
        if dst_count is None:
            return reject('dst-count-not-affine')
        # positions past the written range must not retain old values the
        # splice cannot represent: the write must reach the destination end
        if not _affine_leq_const(_affine_sub(dst_count, count), d0 - 1):
            return reject('write-not-to-dst-end')
        if not _affine_nonneg(count):
            return reject('count-sign-unproven')    # a possibly-empty slice runs zero trips, not
                            # a negative number: no splice/counter update
        # Sparse `extra` keys are not covered by dst_count, so only the
        # positions provably written/cleared may lose theirs: count >=
        # count[1] (tail atoms are >= 0), i.e. d0..d0+count[1]-1.  A
        # concrete count leaves farther keys untouched (preserve them);
        # a symbolic count may or may not reach a farther key, which
        # the splice cannot represent, so reject without mutating.
        extra_written = [k for k in dst.extra if type(k) is int
                         and d0 <= k <= d0 + count[1] - 1]
        if count[0] and any(type(k) is int and k >= d0 + count[1]
                            for k in dst.extra):
            return reject('dst-extra-beyond')

        if value.get("type") == "AstExprIndexExpr":
            src_base = _unwrap_group(value["expr"])
            if src_base.get("type") != "AstExprLocal":
                return reject('src-base-not-local')
            try:
                src = self.eval(src_base, scope)
            except Unsupported:
                return reject('src-unbound')
            if not isinstance(src, SymList):
                return reject('src-not-symlist:' + type(src).__name__)
            src_index = index_at_first(value["index"])
            if src_index is None or src_index[0] != 1 or src_index[1] < 1:
                return reject('src-index-slope-or-first')
            s0 = src_index[1]
            src_count = _affine_value(src.count_expr())
            if src_count is None or \
                    count != (dict(src_count[0]), src_count[1] - s0 + 1):
                return reject('copy-not-src-suffix')
            # a pack's `n` field is not updated by element stores
            if dst.nkey is not None and \
                    (dict(count[0]), count[1] + d0 - 1) != dst_count:
                return reject('dst-nkey-mismatch')
            if src is dst and d0 != s0:
                return reject('self-copy-shifted')    # interleaved read/write would propagate
            if any(type(k) is int and k >= s0 for k in src.extra):
                return reject('src-extra')
            if dst.tail is not None and d0 > len(dst.items) + 1:
                return reject('dst-gap-over-tail')    # gap positions hold tail values, not nil
            final = counter_final() if counter is not None else None
            if not count[0] and count[1] == 0:
                finish_counter(final)   # zero trips: dst untouched
                return True
            drop = s0 - 1
            items = list(src.items[drop:])
            tail = src.tail.drop(max(0, drop - len(src.items))) \
                if src.tail is not None else None
            prefix = list(dst.items[:d0 - 1])
            prefix += [None] * (d0 - 1 - len(prefix))
            # Sparse keys in the nil-padding gap keep their values:
            # carry them into the prefix instead of shadowing them.
            for k in [k for k in dst.extra if type(k) is int
                      and len(dst.items) < k < d0]:
                prefix[k - 1] = dst.extra.pop(k)
            dst.items = prefix + items
            dst.tail = tail
            for k in extra_written:
                del dst.extra[k]
            finish_counter(final)
            return True

        # nil clear of the destination tail: `for i=a,b do dst[i]=nil end`
        if _unwrap_group(value).get("type") != "AstExprConstantNil":
            return reject('value-not-src-index-or-nil')
        if dst.nkey is not None:
            return reject('clear-dst-nkey')    # clearing elements does not shrink pack `n`
        if dst.tail is not None and d0 > len(dst.items) + 1:
            return reject('clear-gap-over-tail')
        final = counter_final() if counter is not None else None
        if not count[0] and count[1] == 0:
            finish_counter(final)   # zero trips: dst untouched
            return True
        dst.items = list(dst.items[:d0 - 1])
        dst.tail = None
        for k in extra_written:
            del dst.extra[k]
        finish_counter(final)
        return True

    def _regfile_numeric_for(self, value, scope, var_loc, counter_loc,
                             counter, d0, count, counter_final,
                             finish_counter, index_at_first, reject):
        """Proven range effect of a handler loop writing the register
        file: `for i=a,b do regs[i]=nil end` (register clear, previously
        plumbing-skipped so the clear was silently dropped) or
        `regs[d0+j]=src[s0+j]` (vararg/multret spill into registers).
        Same proof obligations as the SymList splice: slope exactly 1,
        concrete first position, count provably >= 0 (tail atoms only),
        and a copy consumes exactly the source suffix.  The lifter hook
        applies the effect to known registers / the pack model; without
        a hook the shape stays unproven.  No mutation on reject: the
        hook runs only after every check, and the counter final value
        is computed before it."""
        if not _affine_nonneg(count):
            return reject('regfile-count-sign-unproven')
        hook = getattr(self.L, "regfile_range_effect", None)
        if hook is None:
            return reject('regfile-no-hook')
        if _unwrap_group(value).get("type") == "AstExprConstantNil":
            final = counter_final() if counter is not None else None
            # trips >= count[1] (tail atoms are >= 0); a concrete count
            # is exact.  Only the proven prefix may be cleared.
            hook("clear", d0, max(0, count[1]),
                 count[1] if not count[0] else None, None)
            finish_counter(final)
            return True
        if value.get("type") != "AstExprIndexExpr":
            return reject('regfile-value-not-src-index-or-nil')
        src_base = _unwrap_group(value["expr"])
        if src_base.get("type") != "AstExprLocal":
            return reject('regfile-src-base-not-local')
        try:
            src = self.eval(src_base, scope)
        except Unsupported:
            return reject('regfile-src-unbound')
        if not isinstance(src, SymList):
            return reject('regfile-src-not-symlist:' + type(src).__name__)
        src_index = index_at_first(value["index"])
        if src_index is None or src_index[0] != 1 or src_index[1] < 1:
            return reject('regfile-src-index-slope-or-first')
        s0 = src_index[1]
        src_count = _affine_value(src.count_expr())
        if src_count is None or \
                count != (dict(src_count[0]), src_count[1] - s0 + 1):
            return reject('regfile-copy-not-src-suffix')
        if any(type(k) is int and k >= s0 for k in src.extra):
            return reject('regfile-src-extra')
        final = counter_final() if counter is not None else None
        if not count[0] and count[1] == 0:
            finish_counter(final)   # zero trips: registers untouched
            return True
        drop = s0 - 1
        span = SymList(list(src.items[drop:]),
                       src.tail.drop(max(0, drop - len(src.items)))
                       if src.tail is not None else None,
                       src.nkey)
        hook("copy", d0, max(0, count[1]),
             count[1] if not count[0] else None, span)
        finish_counter(final)
        return True

    def exec_stmt(self, st, scope):
        self.steps += 1
        if self.steps > 2_000_000:
            raise Unsupported("interpreter step limit")
        t = st["type"]
        if t == "AstStatBlock":
            self.exec_block(st["body"], Scope(scope))
        elif t == "AstStatLocal":
            vars_ = st["vars"]
            if len(vars_) == 1:
                v = vars_[0]
                loc = v["location"]
                vals_ast = st["values"]
                if len(vals_ast) == 1 and vals_ast[0]["type"] not in ("AstExprCall", "AstExprVarargs"):
                    x = self.eval(vals_ast[0], scope)
                elif vals_ast:
                    x = self.eval_list(vals_ast, scope, 1)[0]
                else:
                    x = None
                scope.vars[loc] = x
                sp = self.L.special.get(loc)
                if sp is not None and sp[0] == "reg":
                    self.L.special_set(sp, x, self)
            else:
                vals = self.eval_list(st["values"], scope, len(vars_))
                for v, x in zip(vars_, vals):
                    scope.vars[v["location"]] = x
                    sp = self.L.special.get(v["location"])
                    if sp is not None and sp[0] == "reg":
                        self.L.special_set(sp, x, self)
        elif t == "AstStatAssign":
            vars_ = st["vars"]
            if len(vars_) == 1:
                vals_ast = st["values"]
                if len(vals_ast) == 1 and vals_ast[0]["type"] not in ("AstExprCall", "AstExprVarargs"):
                    tg = self.lvalue(vars_[0], scope)
                    x = self.eval(vals_ast[0], scope)
                    self.assign(tg, x, scope)
                else:
                    tg = self.lvalue(vars_[0], scope)
                    x = self.eval_list(vals_ast, scope, 1)[0]
                    self.assign(tg, x, scope)
            else:
                targets = [self.lvalue(v, scope) for v in vars_]
                vals = self.eval_list(st["values"], scope, len(targets))
                if hasattr(self.L, "parallel_values"):
                    vals = self.L.parallel_values(targets, vals, self)
                for tg, x in zip(targets, vals):
                    self.assign(tg, x, scope)
        elif t == "AstStatCompoundAssign":
            tg = self.lvalue(st["var"], scope)
            cur = self.read_lvalue(tg, scope)
            self.assign(tg, self.binop(st["op"], cur, self.eval(st["value"], scope)), scope)
        elif t == "AstStatIf":
            if self.cond_true(self.eval(st["condition"], scope)):
                self.exec_block(st["thenbody"]["body"], Scope(scope))
            elif st.get("elsebody") is not None:
                e = st["elsebody"]
                if e["type"] == "AstStatIf":
                    self.exec_stmt(e, scope)
                else:
                    self.exec_block(e["body"], Scope(scope))
        elif t == "AstStatWhile":
            if self.L.is_dispatch(st):
                raise YieldSig(st)
            n = 0
            while self.cond_true(self.eval(st["condition"], scope)):
                n += 1
                if n > 100000:
                    raise Unsupported("while loop limit")
                try:
                    self.exec_block(st["body"]["body"], Scope(scope))
                except BreakSig:
                    break
                except ContinueSig:
                    continue
        elif t == "AstStatRepeat":
            n = 0
            while True:
                n += 1
                if n > 100000:
                    raise Unsupported("repeat loop limit")
                inner = Scope(scope)
                try:
                    self.exec_block(st["body"]["body"], inner)
                except BreakSig:
                    break
                except ContinueSig:
                    pass
                if self.cond_true(self.eval(st["condition"], inner)):
                    break
        elif t == "AstStatFor":
            a = self.eval(st["from"], scope)
            b = self.eval(st["to"], scope)
            c = self.eval(st["step"], scope) if st.get("step") else 1
            if is_sym(a) or is_sym(b) or is_sym(c):
                # Proven range effect first (packed-list copy/clear,
                # register-file spill/clear, counter final value): a
                # handler loop over a multret/vararg tail length cannot
                # unroll, but its whole effect is provable structurally
                # (see _symbolic_numeric_for).  Unproven shapes keep the
                # old behaviour exactly: _need_jreg + Unsupported, so
                # the block stays honestly unlifted.
                if self._symbolic_numeric_for(st, scope, a, b, c):
                    return
                if hasattr(self.L, "_need_jreg"):
                    self.L._need_jreg(a, b, c)
                raise Unsupported("numeric for with symbolic bounds")
            if a is None or b is None or c is None:
                pass  # bound unknown at capture: skip, like a while with an unknown (falsy) condition
            else:
                i = a
                n = 0
                while (c > 0 and i <= b) or (c <= 0 and i >= b):
                    n += 1
                    if n > 1000000:
                        raise Unsupported("for loop limit")
                    inner = Scope(scope)
                    inner.vars[st["var"]["location"]] = i
                    try:
                        self.exec_block(st["body"]["body"], inner)
                    except BreakSig:
                        break
                    except ContinueSig:
                        pass
                    i = fix_int(i + c)
        elif t == "AstStatForIn":
            vals = self.eval_list(st["values"], scope, 3)
            f, s, ctl = vals
            n = 0
            while f is not None:
                n += 1
                if n > 1000000:
                    raise Unsupported("for-in limit")
                r = self.call(f, [s, ctl])
                r = self.adjust(r, len(st["vars"]))
                if r[0] is None:
                    break
                if is_sym(r[0]):
                    raise Unsupported("symbolic generic for")
                ctl = r[0]
                inner = Scope(scope)
                for v, x in zip(st["vars"], r):
                    inner.vars[v["location"]] = x
                try:
                    self.exec_block(st["body"]["body"], inner)
                except BreakSig:
                    break
                except ContinueSig:
                    pass
        elif t == "AstStatReturn":
            raise ReturnSig(self.eval_multi_list(st["list"], scope))
        elif t == "AstStatBreak":
            raise BreakSig()
        elif t == "AstStatContinue":
            raise ContinueSig()
        elif t == "AstStatExpr":
            e = st["expr"]
            if e["type"] != "AstExprCall":
                raise Unsupported("expression statement " + e["type"])
            self.eval_call(e, scope, stat=True)
        elif t == "AstStatLocalFunction":
            scope.vars[st["name"]["location"]] = LuaFunc(st["func"], scope)
        elif t == "AstStatFunction":
            raise Unsupported("function statement")
        else:
            raise Unsupported("statement " + t)

    def lvalue(self, node, scope):
        t = node["type"]
        if t == "AstExprLocal":
            return ("local", node["local"])
        if t == "AstExprIndexExpr":
            return ("index", self.eval(node["expr"], scope), self.eval(node["index"], scope))
        if t == "AstExprIndexName":
            idx = node.get("_idx")
            if idx is None:
                idx = node["index"].encode("latin-1")
                node["_idx"] = idx
            return ("index", self.eval(node["expr"], scope), idx)
        if t == "AstExprGlobal":
            return ("global", node["global"])
        raise Unsupported("lvalue " + t)

    def read_lvalue(self, tg, scope):
        if tg[0] == "local":
            return self.getvar(scope, tg[1])
        if tg[0] == "index":
            return self.index(tg[1], tg[2])
        raise Unsupported("read global lvalue")

    def assign(self, tg, v, scope):
        if tg[0] == "local":
            self.setvar(scope, tg[1], v)
        elif tg[0] == "index":
            self.newindex(tg[1], tg[2], v)
        elif hasattr(self.L, "set_global"):

            self.L.set_global(tg[1], v)
        else:
            raise Unsupported("assignment to global %s in VM code" % tg[1])

    def eval_list(self, nodes, scope, want):
        """Evaluate an expression list adjusted to `want` values."""
        vals = self.eval_multi_list(nodes, scope)
        return self.adjust(vals, want)

    def adjust(self, m, want):
        if not isinstance(m, Multi):
            m = Multi([m])
        out = list(m.items[:want])
        i = 1
        while len(out) < want:
            if m.tail is not None:
                out.append(m.tail.at(i))
                i += 1
            else:
                out.append(None)
        return out

    def eval_multi_list(self, nodes, scope):
        items = []
        tail = None
        for i, n in enumerate(nodes):
            if i == len(nodes) - 1 and n["type"] in ("AstExprCall", "AstExprVarargs"):
                m = self.eval_multi(n, scope)
                items += m.items
                tail = m.tail
            else:
                items.append(self.eval(n, scope))
        return Multi(items, tail)

    def eval_multi(self, node, scope):
        t = node["type"]
        if t == "AstExprCall":
            r = self.eval_call(node, scope)
            return r if isinstance(r, Multi) else Multi([r])
        if t == "AstExprVarargs":
            return self.L.varargs(scope)
        return Multi([self.eval(node, scope)])

    def eval(self, node, scope):
        f = _EVAL_DISPATCH.get(node["type"])
        if f is None:
            raise Unsupported("expression " + node["type"])
        return f(self, node, scope)

    def _ev_num(self, node, scope):
        v = node.get("_v")
        if v is None:
            v = fix_int(node["value"])
            node["_v"] = v
        return v

    def _ev_str(self, node, scope):
        v = node.get("_v")
        if v is None:
            v = node["value"].encode("latin-1")
            node["_v"] = v
        return v

    def _ev_bool(self, node, scope):
        return node["value"]

    def _ev_nil(self, node, scope):
        return None

    def _ev_local(self, node, scope):
        return self.getvar(scope, node["local"])

    def _ev_global(self, node, scope):
        return self.L.global_value(node["global"])

    def _ev_group(self, node, scope):
        return self.eval(node["expr"], scope)

    def _ev_indexexpr(self, node, scope):
        obj = self.eval(node["expr"], scope)
        if obj is None:
            raise Unsupported("index nil @%s" % node["location"])
        return self.index(obj, self.eval(node["index"], scope))

    def _ev_indexname(self, node, scope):
        obj = self.eval(node["expr"], scope)
        if obj is None:
            raise Unsupported("index nil @%s" % node["location"])
        idx = node.get("_idx")
        if idx is None:
            idx = node["index"].encode("latin-1")
            node["_idx"] = idx
        return self.index(obj, idx)

    def _ev_call(self, node, scope):
        r = self.eval_call(node, scope)
        return r.first() if isinstance(r, Multi) else r

    def _ev_varargs(self, node, scope):
        return self.L.varargs(scope).first()

    def _ev_binary(self, node, scope):
        op = node["op"]
        if op == "And":
            a = self.eval(node["left"], scope)
            return self.eval(node["right"], scope) if self.cond_true(a) else a
        if op == "Or":
            a = self.eval(node["left"], scope)
            return a if self.cond_true(a) else self.eval(node["right"], scope)
        return self.binop(op, self.eval(node["left"], scope), self.eval(node["right"], scope))

    def _ev_unary(self, node, scope):
        return self.unop(node["op"], self.eval(node["expr"], scope))

    def _ev_ifelse(self, node, scope):
        c = self.eval(node["condition"], scope)
        return self.eval(node["trueExpr"] if self.cond_true(c) else node["falseExpr"], scope)

    def _ev_table(self, node, scope):
        return self.table_ctor(node, scope)

    def _ev_func(self, node, scope):
        return LuaFunc(node, scope)

    def _ev_typeassert(self, node, scope):
        return self.eval(node["expr"], scope)

    def table_ctor(self, node, scope):
        items = node["items"]

        tb = LTable()
        pos = 1
        symbolic = False
        for i, it in enumerate(items):
            if it["kind"] == "item":
                last = i == len(items) - 1
                if last and it["value"]["type"] in ("AstExprCall", "AstExprVarargs"):
                    m = self.eval_multi(it["value"], scope)
                    if m.tail is not None:
                        lst = SymList([tb.h.get(k) for k in range(1, pos)] + m.items, m.tail,
                                      nkey=None)
                        return lst
                    for v in m.items:
                        tb.set(pos, v)
                        pos += 1
                else:
                    tb.set(pos, self.eval(it["value"], scope))
                    pos += 1
            else:
                k = it["key"]["value"].encode("latin-1") if it["kind"] == "record" else self.eval(it["key"], scope)
                v = self.eval(it["value"], scope)
                if is_sym(k):
                    symbolic = True
                tb.set(k, v)
        if symbolic:
            raise Unsupported("symbolic key in table constructor")
        return tb

    def binop(self, op, a, b):
        if is_sym(a) or is_sym(b) or isinstance(a, (SymList, RegFile)) or isinstance(b, (SymList, RegFile)):
            return self.L.sym_binop(op, a, b)
        if op in ("Add", "Sub", "Mul", "Div", "FloorDiv", "Mod", "Pow"):
            x, y = lua_num(a), lua_num(b)
            if x is None or y is None:
                raise Unsupported("arith on %r %r" % (a, b))
            return arith(op, x, y)
        if op == "Concat":
            def s(v):
                if isinstance(v, bytes):
                    return v
                if isinstance(v, (int, float)):
                    return fmt_num(v).encode()
                raise Unsupported("concat")
            return s(a) + s(b)
        if op == "CompareEq":
            return lua_eq(a, b)
        if op == "CompareNe":
            return not lua_eq(a, b)
        if op in ("CompareLt", "CompareLe", "CompareGt", "CompareGe"):
            if not ((isinstance(a, (int, float)) and isinstance(b, (int, float)) and not isinstance(a, bool)
                     and not isinstance(b, bool)) or (isinstance(a, bytes) and isinstance(b, bytes))):
                raise Unsupported("compare %r %r" % (a, b))
            return {"CompareLt": a < b, "CompareLe": a <= b, "CompareGt": a > b, "CompareGe": a >= b}[op]
        raise Unsupported("binop " + op)

    def unop(self, op, a):
        if is_sym(a) or isinstance(a, SymList):
            return self.L.sym_unop(op, a)
        if op == "Not":
            return not truthy(a)
        if op == "Minus":
            x = lua_num(a)
            if x is None:
                raise Unsupported("unm")
            return fix_int(-x)
        if op == "Len":
            if isinstance(a, bytes):
                return len(a)
            if isinstance(a, LTable):
                return a.length()
            raise Unsupported("len of %r" % (a,))
        raise Unsupported("unop " + op)

    def index(self, obj, key):
        return self.L.index(obj, key, self)

    def newindex(self, obj, key, v):
        self.L.newindex(obj, key, v, self)

    def eval_call(self, node, scope, stat=False):
        fnode = node["func"]
        if node.get("self"):
            obj = self.eval(fnode["expr"], scope)
            fn = self.index(obj, fnode["index"].encode("latin-1"))
            args = self.eval_multi_list(node["args"], scope)
            args = Multi([obj] + args.items, args.tail)
        else:
            fn = self.eval(fnode, scope)
            args = self.eval_multi_list(node["args"], scope)
        return self.call(fn, args, stat=stat)

    def call(self, fn, args, stat=False):
        if not isinstance(args, Multi):
            args = Multi(list(args))
        if isinstance(fn, LuaFunc):
            return self.call_lua(fn, args)
        if isinstance(fn, Builtin):
            return self.L.call_builtin(fn, args, self, stat)
        return self.L.call_symbolic(fn, args, self, stat)

    def call_lua(self, fn, args):
        node = fn.node
        scope = Scope(fn.env)
        vals = self.adjust(args, len(node["args"]))
        for a, v in zip(node["args"], vals):
            scope.vars[a["location"]] = v
        if node.get("vararg"):
            rest = Multi(args.items[len(node["args"]):], args.tail.drop(max(0, len(node["args"]) - len(args.items)))
                         if args.tail is not None else None)
            scope.vars["..."] = rest
        try:
            self.exec_block(node["body"]["body"], scope)
        except ReturnSig as r:
            return r.values
        return Multi([])

# expression-type dispatch (eval used to be a 15-branch string if-chain; it
# is one of the hottest functions of the whole pipeline)
_EVAL_DISPATCH = {
    "AstExprConstantNumber": Interp._ev_num,
    "AstExprConstantString": Interp._ev_str,
    "AstExprConstantBool": Interp._ev_bool,
    "AstExprConstantNil": Interp._ev_nil,
    "AstExprLocal": Interp._ev_local,
    "AstExprGlobal": Interp._ev_global,
    "AstExprGroup": Interp._ev_group,
    "AstExprIndexExpr": Interp._ev_indexexpr,
    "AstExprIndexName": Interp._ev_indexname,
    "AstExprCall": Interp._ev_call,
    "AstExprVarargs": Interp._ev_varargs,
    "AstExprBinary": Interp._ev_binary,
    "AstExprUnary": Interp._ev_unary,
    "AstExprIfElse": Interp._ev_ifelse,
    "AstExprTable": Interp._ev_table,
    "AstExprFunction": Interp._ev_func,
    "AstExprTypeAssertion": Interp._ev_typeassert,
}

def lua_eq(a, b):
    if isinstance(a, bool) or isinstance(b, bool):
        return a is b
    if isinstance(a, (int, float)) and isinstance(b, (int, float)):
        return a == b
    if isinstance(a, bytes) and isinstance(b, bytes):
        return a == b
    return a is b

def fmt_num(v):
    if isinstance(v, int):
        return str(v)
    if v != v:
        return "nan"
    if math.isinf(v):
        return "inf" if v > 0 else "-inf"
    if v.is_integer() and abs(v) < 1e15:
        return str(int(v))
    r = "%.14g" % v
    if float(r) != v:
        r = "%.17g" % v
    return r
