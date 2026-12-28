"""Decompiled-C → abstract-IL extractor (M5 #27).

The Ghidra backend builds the slicer's IL from Ghidra's **High P-Code SSA** —
true def-use Varnodes. A non-Ghidra backend (rizin/r2ghidra ``pdg`` or angr's
decompiler) only hands us **pseudo-C text**, so this module recovers a *lighter*
IL from that text: per-function call sites with their argument variables, plus a
single-def-per-variable use→def map mined from ``lhs = callee(...)`` assignments.

Fidelity gap — be honest:
  * No real SSA: one ``defs[(var, func)]`` entry per variable, last writer wins.
    Re-assigned variables and phi-merges are lost (Ghidra recovers them).
  * No per-instruction addresses (the text has none), so the angr reachability
    stage (#5), which keys on ``sink_addr``/function-entry, is skipped for this
    backend — the slice + oracle still run.
  * Recall is bounded by the decompiler's call recovery: indirect calls
    (``(*fp)(...)``) carry no callee name and are dropped.

What it DOES recover faithfully enough to slice + confirm: direct libc-name call
sites, their positional argument variable names (the basis of the memory-flow
pass: ``read(fd, buf, n) → strcpy(dst, buf)`` shares ``buf``), and return-value
flow (``p = getenv("X"); system(p);``) via the assignment def-map.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from ..il import Inst, Kind

# Names that look like calls but are control flow / operators, never callees.
_KEYWORDS = frozenset({
    "if", "for", "while", "switch", "return", "sizeof", "do", "else",
    "case", "goto", "default", "typedef", "struct", "union", "enum",
    "__assert_fail", "CONCAT11", "CONCAT22", "CONCAT44", "SUB84", "SUB164",
    "ZEXT48", "ZEXT416", "SEXT48", "CARRY4", "SBORROW4",
})

# Identifier prefixes r2/r2ghidra/angr attach to recovered symbols; stripped so the
# taint model + bug-class lenses match clean libc names (``read``, ``strcpy``).
_PREFIX_RE = re.compile(r"\b(?:sym\.imp\.|sym\.|imp\.|dbg\.|reloc\.|_imp_)")
_IDENT_RE = re.compile(r"[A-Za-z_]\w*")
_CALL_HEAD_RE = re.compile(r"([A-Za-z_][\w.]*)\s*\(")
_COMMENT_OR_LITERAL_RE = re.compile(
    r'''/\*.*?\*/|//[^\n]*|'(?:[^'\\\n]|\\.)*'|"(?:[^"\\\n]|\\.)*"''', re.DOTALL
)
_STASHED_RE = re.compile(r'"(\d+)"')


def normalize_c(code: str) -> str:
    """Strip decompiler symbol prefixes so libc names are bare (``sym.imp.read`` →
    ``read``). Idempotent; safe to apply to already-clean angr output."""
    return _PREFIX_RE.sub("", code)


def normalize_name(name: str) -> str:
    """Bare callee symbol for a (possibly prefixed) recovered name."""
    return _PREFIX_RE.sub("", name).split(".")[-1]


def _statements(body: str) -> tuple[list[str], list[str]]:
    """Split a body into statements, each on one line. Comments are dropped. String and
    char literals are swapped for their index (``f("a;b")`` -> ``f("0")``) so a ``;``,
    comma or bracket in one is not read as syntax. Returns (statements, literals)."""
    literals: list[str] = []

    def stash(m: re.Match[str]) -> str:
        if m[0].startswith("/"):
            return " "
        literals.append(m[0])
        return f'"{len(literals) - 1}"'

    code = normalize_c(_COMMENT_OR_LITERAL_RE.sub(stash, body))
    parts = (" ".join(part.split()) for part in re.split(r"[;{}]", code))
    return [part for part in parts if part], literals


def _split_top_commas(s: str) -> list[str]:
    """Split an argument list on commas at paren/bracket depth 0."""
    out: list[str] = []
    depth = 0
    start = 0
    for i, ch in enumerate(s):
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == "," and depth == 0:
            out.append(s[start:i])
            start = i + 1
    out.append(s[start:])
    return [a for a in (x.strip() for x in out) if a]


def _match_args(s: str, open_idx: int) -> tuple[str, int]:
    """Given ``s`` and the index of an opening ``(``, return (inner, end_idx) where
    inner is the balanced argument text and end_idx is the index past the ``)``."""
    depth = 0
    for i in range(open_idx, len(s)):
        if s[i] == "(":
            depth += 1
        elif s[i] == ")":
            depth -= 1
            if depth == 0:
                return s[open_idx + 1:i], i + 1
    return s[open_idx + 1:], len(s)


def _find_calls(expr: str) -> list[tuple[str, str, int]]:
    """Every outermost ``name(...)`` in ``expr``, left to right, as
    (name, inner_args, start). Skips control keywords."""
    calls: list[tuple[str, str, int]] = []
    pos = 0
    while (m := _CALL_HEAD_RE.search(expr, pos)) is not None:
        name = m.group(1)
        if name.split(".")[-1] in _KEYWORDS:
            pos = m.end()
            continue
        inner, pos = _match_args(expr, m.end() - 1)
        calls.append((name, inner, m.start()))
    return calls


def _simple_var(arg: str) -> str | None:
    """If ``arg`` is a simple (possibly &/\\*/cast-decorated) identifier, return the
    bare variable name; else None. ``&buf`` → ``buf``, ``(char *)p`` → ``p``."""
    a = arg.strip()
    a = re.sub(r"^\((?:[\w\s*]+)\)\s*", "", a)  # drop a leading cast
    a = a.lstrip("&*")
    m = _IDENT_RE.fullmatch(a)
    if m and a not in _KEYWORDS:
        return a
    return None


@dataclass
class _Ctx:
    func: str
    counter: int
    insts: list[Inst]
    defs: dict[tuple[str, str], int]
    callgraph: dict[str, list[str]]
    literals: list[str]
    var_def: dict[str, int] = field(default_factory=dict)

    def _new(self) -> int:
        self.counter += 1
        return self.counter

    def build_call(self, name: str, inner: str) -> int:
        arg_ids: list[int] = []
        arg_vars: list[str | None] = []
        for arg in _split_top_commas(inner):
            nested = [self.build_call(name, args) for name, args, _ in _find_calls(arg)]
            if nested:
                # the argument is a call, or is computed from one — wire its node as the
                # operand so the slicer walks into it (``system((char *)getenv("X"))``).
                arg_ids.append(nested[0])
                arg_vars.append(None)
                continue
            var = _simple_var(arg)
            if var is not None:
                vid = self._new()
                self.insts.append(Inst(id=vid, func=self.func, addr=0, kind=Kind.VAR, var=var))
                d = self.var_def.get(var)
                if d is not None:
                    self.defs[(var, self.func)] = d
                arg_ids.append(vid)
                arg_vars.append(var)
            else:
                cid = self._new()
                text = _STASHED_RE.sub(lambda m: self.literals[int(m[1])], arg)
                self.insts.append(Inst(id=cid, func=self.func, addr=0, kind=Kind.CONST, text=text))
                arg_ids.append(cid)
                arg_vars.append(None)
        call_id = self._new()
        dest = normalize_name(name)
        # Synthetic *ordinal* address = creation order. We have no real VA from
        # pseudo-C text; the slicer's memory-flow pass only needs source-before-sink
        # ordering, which call-creation order guarantees. (The contract `offset` is
        # therefore an intra-run ordinal for non-Ghidra backends, not a VA — and the
        # angr reachability stage, which needs real VAs, is disabled for them.)
        self.insts.append(Inst(
            id=call_id, func=self.func, addr=call_id, kind=Kind.CALL,
            dest=dest, args=arg_ids, arg_vars=arg_vars,
        ))
        self.callgraph.setdefault(self.func, [])
        if dest not in self.callgraph[self.func]:
            self.callgraph[self.func].append(dest)
        return call_id


_ASSIGN_RE = re.compile(r"^\s*(?:[A-Za-z_][\w \t*]*?\b)?([A-Za-z_]\w*)\s*=\s*(?![=])(.+)$")


def _lhs_var(stmt: str) -> tuple[str, str] | None:
    """Detect a top-level assignment ``... lhs = rhs``. Returns (lhs, rhs) or None.
    Rejects ``==``/``<=``/``>=``/``!=`` and compound ops by requiring a lone ``=``."""
    # find the first '=' that is not part of a comparison/compound operator
    depth = 0
    for i, ch in enumerate(stmt):
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == "=" and depth == 0:
            prev = stmt[i - 1] if i else ""
            nxt = stmt[i + 1] if i + 1 < len(stmt) else ""
            if prev in "=<>!+-*/%&|^" or nxt == "=":
                continue
            lhs_raw, rhs = stmt[:i], stmt[i + 1:]
            m = re.search(r"([A-Za-z_]\w*)\s*$", lhs_raw)
            if m:
                return m.group(1), rhs.strip()
            return None
    return None


def build_il(
    decompiled: dict[str, str], *, counter_start: int = 0
) -> tuple[list[Inst], dict[tuple[str, str], int], dict[str, list[str]]]:
    """Build (insts, defs, callgraph) from a ``{func: pseudo_c}`` map.

    The IL is consumed by the same ``BackwardSlicer`` / ``analyze.scan`` the Ghidra
    backend feeds — only the *source* of the IL differs.
    """
    insts: list[Inst] = []
    defs: dict[tuple[str, str], int] = {}
    callgraph: dict[str, list[str]] = {}
    counter = counter_start
    for func, body in decompiled.items():
        statements, literals = _statements(body)
        ctx = _Ctx(func, counter, insts, defs, callgraph, literals)
        for stmt in statements:
            assign = _lhs_var(stmt)
            calls = _find_calls(stmt)
            ids = [ctx.build_call(name, inner) for name, inner, _ in calls]
            if assign is None:
                continue
            lhs, rhs = assign
            rhs_start = len(stmt) - len(rhs)
            rhs_ids = [i for i, call in zip(ids, calls, strict=True) if call[2] >= rhs_start]
            if rhs_ids:
                ctx.var_def[lhs] = rhs_ids[0]
                continue
            rhs_var = _simple_var(rhs)
            if rhs_var is not None and rhs_var in ctx.var_def:
                ctx.var_def[lhs] = ctx.var_def[rhs_var]  # copy propagation
        counter = ctx.counter
    return insts, defs, callgraph
