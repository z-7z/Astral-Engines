"""wYnFuscate deobfuscator by axom0022 (Axomic), integrated with the
owner's permission. Source: https://github.com/axom0022/wynfuscate-deobf-byaxom
Local changes: safe arithmetic folding instead of eval; entry wrapper
that delivers source only. No network or subprocess use.
"""
from __future__ import annotations

version = "1.4.1"
