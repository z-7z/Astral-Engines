"""Canonicalise per-build randomised identifiers to the names the
lift was written against.

Newer wYnFuscate builds randomise every internal identifier per
sample (library table, id map, proto container, dispatch opcode
variable, xor helper, program counter), while the VM structure is
unchanged. The original lift hard-codes one build's names
(O9/IF/XH/Q1/O6/Qp), so it extracted zero handlers on renamed
builds. Here the roles are discovered structurally and renamed
token-wise to the canonical names; pre-existing canonical tokens
(unrelated locals) are moved aside first so nothing merges.
The sample is only read as text, never executed.
"""
from __future__ import annotations
import collections
import re

CANON = {'lib': 'O9', 'map': 'IF', 'container': 'XH',
         'opvar': 'Q1', 'xor': 'O6', 'pc': 'Qp'}
VM_ANCHOR_ID = '18603'


def _discover(src):
    pairs = collections.Counter(
        (a, b) for a, b, _ in re.findall(r'(\w+)\[(\w+)\[(\d+)\]\]', src))
    if not pairs:
        return None
    (lib, mp), count = pairs.most_common(1)[0]
    if count < 50:
        return None
    fns = list(re.finditer(
        re.escape(lib) + r'\[' + re.escape(mp) + r'\[(\d+)\]\]=function\(([^)]*)\)', src))
    best = None
    for i, m in enumerate(fns):
        end = fns[i + 1].start() if i + 1 < len(fns) else len(src)
        body = src[m.start():end]
        cc = collections.Counter(re.findall(r'\b(\w+)[<>]=?\d+ then', body))
        if cc and (best is None or cc.most_common(1)[0][1] > best[0]):
            best = (cc.most_common(1)[0][1], m, cc.most_common(1)[0][0], body)
    if best is None or best[0] < 20:
        return None
    _, m, opvar, body = best
    params = [p.strip() for p in m.group(2).split(',') if p.strip()]
    if not params:
        return None
    xor = None
    xc = collections.Counter(re.findall(
        r'=(\w+)\(' + re.escape(lib) + r'\[' + re.escape(mp) + r'\[\d+\]\],\1\(', src))
    if xc:
        xor = xc.most_common(1)[0][0]
    pc = None
    pm = re.search(r'local (\w+)=1 local \w+=false local \w+=0', body)
    if pm:
        pc = pm.group(1)
    return {'lib': lib, 'map': mp, 'container': params[0],
            'opvar': opvar, 'xor': xor, 'pc': pc, 'vm_id': m.group(1)}


def canonicalize(src):
    roles = _discover(src)
    if roles is None:
        return src
    renames = {}
    for role, canon in CANON.items():
        old = roles.get(role)
        if old and old != canon:
            renames[old] = canon
    if not renames and roles['vm_id'] == VM_ANCHOR_ID:
        return src
    # Move pre-existing canonical tokens aside (unrelated locals in
    # renamed builds) so renaming never merges two identifiers.
    # Rename only in code segments: string literals (the encoded
    # payload blob, alphabet data) must stay byte-identical.
    seg_re = re.compile(r'"(?:[^"\\]|\\.)*"|\'(?:[^\'\\]|\\.)*\'|\[(=*)\[[\s\S]*?\]\1\]')
    tokens = []
    pos = 0
    for m in seg_re.finditer(src):
        tokens.append((False, src[pos:m.start()]))
        tokens.append((True, m.group(0)))
        pos = m.end()
    tokens.append((False, src[pos:]))

    def rename_code(text, old, new):
        return re.sub(r'\b' + re.escape(old) + r'\b', new, text)

    for canon in set(renames.values()):
        if any(not is_lit and re.search(r'\b' + canon + r'\b', t) for is_lit, t in tokens):
            aside = 'zzCanon' + canon
            while re.search(r'\b' + aside + r'\b', src):
                aside += 'z'
            tokens = [(is_lit, t if is_lit else rename_code(t, canon, aside))
                      for is_lit, t in tokens]
    for old, canon in renames.items():
        tokens = [(is_lit, t if is_lit else rename_code(t, old, canon))
                  for is_lit, t in tokens]
    src = ''.join(t for _, t in tokens)
    src = src.replace(
        f"{CANON['lib']}[{CANON['map']}[{roles['vm_id']}]]=function",
        f"{CANON['lib']}[{CANON['map']}[{VM_ANCHOR_ID}]]=function", 1)
    return src
