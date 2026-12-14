"""Declarative assertion evaluator.

Gates are data, not code. This module is the only place that knows how to execute
them, which is what lets the skill and the MCP server run identical logic
without duplicating it.
"""
from __future__ import annotations

import json
import re
import subprocess
import sys
from dataclasses import dataclass
from typing import Any

from .model import MISSING, Context, is_evidence, parse_time, provenance_of, unwrap


@dataclass
class Result:
    ok: bool
    reason: str = ""
    vacuous: bool = False   # held only because there was nothing to check

    def __bool__(self) -> bool:
        return self.ok


OK = Result(True)
VACUOUS = Result(True, vacuous=True)

# Upper bound on the string handed to re.search. See the matches operator.
MAX_MATCH_SUBJECT = 4096

# Wall-clock budget for a single re.search call. This is the real ReDoS guard;
# MAX_MATCH_SUBJECT only bounds a huge but well-behaved input, and does nothing
# for a catastrophically-backtracking pattern - measured hanging at ~25-30
# characters, five orders of magnitude under that cap. One second is generous
# for any legitimate adapter-authored pattern against a <=4096-char subject and
# short enough that a pathological one fails the gate instead of hanging the run.
MATCH_TIMEOUT_SECONDS = 1.0


# The worker run in a subprocess for _search_with_timeout. Stdlib-only (json,
# re, sys) so it needs no path setup; pattern/subject arrive via stdin as JSON
# to avoid any shell-quoting or argv-length concerns with adversarial input.
#
# It runs isolated (-I): `python -c` otherwise puts the working directory first
# on sys.path, and the working directory is usually the repository under
# examination. A json.py or re.py committed there would be imported in place of
# the stdlib module and run on every `matches` gate, exec resolvers or not.
_MATCH_WORKER_FLAGS = ("-I", "-S")
_MATCH_WORKER_SRC = (
    "import json, re, sys\n"
    "d = json.loads(sys.stdin.read())\n"
    "try:\n"
    "    m = re.search(d['pattern'], d['subject'])\n"
    "    sys.stdout.write(json.dumps({'ok': True, 'matched': bool(m)}))\n"
    "except Exception as e:\n"
    "    sys.stdout.write(json.dumps({'ok': False, 'error': str(e)}))\n"
)


def _search_with_timeout(pattern: str, subject: str, timeout: float):
    """Run re.search in a worker subprocess with a wall-clock budget.

    This used to run on a `threading.Thread` and reclaim control via
    `Thread.join(timeout)`. That does not work: CPython's `_sre` extension
    holds the GIL for the entire duration of a single `re.search` call and
    never checks back in until the match returns, so the *caller's* thread
    cannot resume running Python bytecode at the timeout boundary either - it
    is starved right alongside the runaway match. Measured on a ~26-character
    adversarial input against a 1.0s budget: 7+ seconds wall-clock, not 1,
    and unbounded beyond that as the input grows. A subprocess has no such
    coupling: `subprocess.run(..., timeout=timeout)` SIGKILLs the child at
    the deadline regardless of what it is doing internally (backtracking is
    still consuming CPU, but in a process the OS can and does kill on
    schedule), which is what makes this a genuine hard bound instead of a
    cooperative one. The `regex` third-party module's own `timeout=` kwarg
    was also tried and rejected: it returned promptly for one pathological
    pattern but hung past a 30s shell timeout on a second one, so it is not
    a reliable guarantee either.

    Returns ("ok", matched_bool), ("timeout", None), or ("error", exception).
    """
    try:
        proc = subprocess.run(
            [sys.executable, *_MATCH_WORKER_FLAGS, "-c", _MATCH_WORKER_SRC],
            input=json.dumps({"pattern": pattern, "subject": subject}),
            capture_output=True, text=True, timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return "timeout", None
    try:
        out = json.loads(proc.stdout)
    except (json.JSONDecodeError, ValueError):
        return "error", RuntimeError(
            (proc.stderr or "match worker produced no parseable output")[:300])
    if not out.get("ok"):
        return "error", re.error(out.get("error", "invalid pattern"))
    return "ok", out.get("matched")


def _fail(msg: str) -> Result:
    return Result(False, msg)


def _num(v: Any):
    if isinstance(v, bool):
        return None
    return v if isinstance(v, (int, float)) else None


def _note_suffix(node: Any) -> str:
    """Surface an author's note on an unmeasured value, so a flagged gap reads as
    transparent in the failure reason instead of a bare 'unmeasured'. A guardrail
    the human could not yet commit to, and a measured quantity nobody could
    observe, both go through this: the note is where the agent records what it
    tried, so the block explains itself to whoever reads it next."""
    if is_evidence(node):
        note = node.get("note")
        if note:
            return f" ({note})"
    return ""


def _compare(ctx: Context, a_ref: Any, b_ref: Any, op: str) -> Result:
    a, b = ctx.resolve(a_ref), ctx.resolve(b_ref)
    if a is MISSING:
        return _fail(f"{a_ref} is missing or unmeasured{_note_suffix(ctx.resolve_node(a_ref))}")
    if b is MISSING:
        return _fail(f"{b_ref} is missing or unmeasured{_note_suffix(ctx.resolve_node(b_ref))}")

    ta, tb = parse_time(a), parse_time(b)
    if ta and tb and not (_num(a) is not None and _num(b) is not None):
        a, b = ta, tb
    else:
        na, nb = _num(a), _num(b)
        if na is not None and nb is not None:
            a, b = na, nb

    try:
        res = {
            "lt": a < b, "lte": a <= b, "gt": a > b, "gte": a >= b,
            "eq": a == b, "ne": a != b,
        }[op]
    except TypeError:
        return _fail(f"cannot compare {a_ref} ({a!r}) with {b_ref} ({b!r})")

    if res:
        return OK
    sym = {"lt": "<", "lte": "<=", "gt": ">", "gte": ">=", "eq": "==", "ne": "!="}[op]
    return _fail(f"{a_ref} ({a}) {sym} {b_ref} ({b}) is false")


def _derivation_root_problem(ref: str, ctx: Context, _seen: set | None = None) -> str | None:
    """Walk derived_from to its roots. One hop is not enough.

    Checking only direct parents means asserted -> derived -> derived launders an
    assertion into evidence with a single extra hop. A derivation that cannot name
    resolvable parents is not a derivation either, so an unresolvable parent fails
    rather than falling through to a string literal.
    """
    seen = _seen if _seen is not None else set()
    if ref in seen:
        return f"{ref} has a circular derivation"
    seen.add(ref)

    node = ctx.resolve_node(ref)
    if node is MISSING or node is None:
        return f"derivation references {ref}, which does not resolve"
    prov = provenance_of(node)
    if prov is None:
        return f"derivation references {ref}, which carries no provenance"
    if prov == "asserted":
        return f"derivation roots in asserted value {ref}; evidence laundering"
    if prov == "unmeasured":
        return f"derivation roots in unmeasured value {ref}"
    if prov == "observed":
        return None

    parents = node.get("derived_from") or []
    if not parents:
        return f"{ref} is derived but names no parents"
    for parent in parents:
        problem = _derivation_root_problem(parent, ctx, seen)
        if problem:
            return problem
    return None


def evaluate(expr: Any, ctx: Context) -> Result:
    if expr is True:
        return OK
    if expr is False:
        return _fail("literal false")
    if not isinstance(expr, dict) or len(expr) != 1:
        return _fail(f"malformed assertion: {expr!r}")

    (op, arg), = expr.items()

    # --- boolean combinators -------------------------------------------------
    if op == "all":
        results = []
        for sub in arg:
            r = evaluate(sub, ctx)
            if not r:
                return r
            results.append(r)
        return VACUOUS if results and all(x.vacuous for x in results) else OK

    if op == "any":
        reasons = []
        for sub in arg:
            r = evaluate(sub, ctx)
            if r:
                return r
            reasons.append(r.reason)
        return _fail("no alternative held: " + "; ".join(reasons))

    if op == "not":
        if not evaluate(arg, ctx):
            return OK
        # Render the negated form legibly rather than dumping the raw expression.
        if isinstance(arg, dict) and len(arg) == 1:
            (inner_op, inner_arg), = arg.items()
            if inner_op == "matches":
                v = ctx.resolve(inner_arg[0])
                return _fail(f"{inner_arg[0]} ('{v}') matches disallowed pattern /{inner_arg[1]}/")
            if inner_op in {"eq", "in", "exists"}:
                return _fail(f"{inner_arg if inner_op != 'exists' else inner_arg} unexpectedly satisfied '{inner_op}'")
        return _fail(f"condition held but should not: {arg!r}")

    if op == "implies":
        cond, then = arg
        if not evaluate(cond, ctx):
            return VACUOUS  # precondition never fired; nothing was checked
        r = evaluate(then, ctx)
        return OK if r else _fail(f"precondition held but {r.reason}")

    # --- existence -----------------------------------------------------------
    if op == "exists":
        node = ctx.resolve_node(arg)
        if node is MISSING or node is None:
            return _fail(f"{arg} is not set")
        if is_evidence(node) and provenance_of(node) == "unmeasured":
            return _fail(f"{arg} is explicitly unmeasured{_note_suffix(node)}")
        if unwrap(node) is MISSING:
            return _fail(f"{arg} has no value")
        if isinstance(node, (list, dict, str)) and len(node) == 0:
            return _fail(f"{arg} is empty")
        return OK

    if op == "min_items":
        ref, n = arg
        node = ctx.resolve(ref)
        if not isinstance(node, list):
            return _fail(f"{ref} is not a list (got {type(node).__name__})")
        return OK if len(node) >= n else _fail(f"{ref} has {len(node)} item(s), needs {n}")

    if op == "lookup_exists":
        map_ref, key_ref = arg
        m = ctx.resolve(map_ref)
        k = ctx.resolve(key_ref)
        if not isinstance(m, dict):
            return _fail(f"{map_ref} is not a map")
        if k not in m:
            return _fail(f"{map_ref} has no entry for '{k}'")
        return OK

    # --- comparison ----------------------------------------------------------
    if op in {"lt", "lte", "gt", "gte", "eq", "ne"}:
        return _compare(ctx, arg[0], arg[1], op)

    if op == "same":
        a, b = ctx.resolve(arg[0]), ctx.resolve(arg[1])
        if a is MISSING or b is MISSING:
            return _fail(f"cannot compare, one of {arg} is missing")
        return OK if a == b else _fail(f"{arg[0]} ({a}) != {arg[1]} ({b})")

    if op == "before":
        a, b = parse_time(ctx.resolve(arg[0])), parse_time(ctx.resolve(arg[1]))
        if not a or not b:
            return _fail(f"{arg} are not both timestamps")
        return OK if a < b else _fail(f"{arg[0]} ({a.date()}) is not before {arg[1]} ({b.date()})")

    if op == "in":
        ref, allowed = arg
        v = ctx.resolve(ref)
        if v is MISSING:
            return _fail(f"{ref} is missing")
        return OK if v in allowed else _fail(f"{ref} is '{v}', expected one of {allowed}")

    if op == "matches":
        ref, pattern = arg
        v = ctx.resolve(ref)
        if not isinstance(v, str):
            return _fail(f"{ref} is not a string")
        # Adapter patterns are third-party. Two independent guards: cap the subject
        # against a huge but well-behaved input, and bound wall-clock time against a
        # catastrophically-backtracking pattern - the cap alone does nothing for that
        # shape, since the blow-up is exponential in the match, not the input size.
        subject = v[:MAX_MATCH_SUBJECT]
        status, res = _search_with_timeout(pattern, subject, MATCH_TIMEOUT_SECONDS)
        if status == "timeout":
            return _fail(
                f"{ref} ('{subject[:60]}') did not match or fail against /{pattern}/ within "
                f"{MATCH_TIMEOUT_SECONDS}s; treating as failed rather than hanging the run "
                f"(the pattern may be catastrophically backtracking)")
        if status == "error":
            raise res
        return OK if res else _fail(f"{ref} ('{subject[:60]}') does not match /{pattern}/")

    # --- evidence typing (the spec's central rule) ---------------------------
    if op == "provenance_in":
        ref, allowed = arg
        node = ctx.resolve_node(ref)
        if node is MISSING or node is None:
            return _fail(f"{ref} is missing (evidence required: {'/'.join(allowed)})")
        p = provenance_of(node)
        if p is None:
            return _fail(f"{ref} carries no provenance; evidence-typed value required")
        if p not in allowed:
            if p == "asserted":
                who = node.get("asserted_by", "someone")
                return _fail(
                    f"{ref} is asserted by {who}, but this gate authorizes enforcement "
                    f"and requires {'/'.join(allowed)}. Measure it, do not state it."
                )
            if p == "unmeasured":
                return _fail(f"{ref} is unmeasured. The gate blocks rather than estimating."
                             f"{_note_suffix(node)}")
            return _fail(f"{ref} provenance is '{p}', requires {'/'.join(allowed)}")
        if p == "observed":
            src = node.get("source") or {}
            if not src.get("system") or not src.get("ref"):
                return _fail(f"{ref} claims observed but has no re-runnable source")
        if p == "derived":
            bad = _derivation_root_problem(ref, ctx)
            if bad:
                return _fail(bad)
        return OK

    # --- iteration -----------------------------------------------------------
    if op in {"each", "each_any"}:
        coll = ctx.resolve(arg["in"])
        if coll is MISSING or coll is None:
            return _fail(f"{arg['in']} is missing")
        if not isinstance(coll, list):
            return _fail(f"{arg['in']} is not a list")
        if not coll:
            return _fail(f"{arg['in']} is empty") if op == "each_any" else VACUOUS

        failures = []
        for i, item in enumerate(coll):
            label = item.get("id") if isinstance(item, dict) and item.get("id") else f"[{i}]"
            sub = ctx.bind(item=item, outer=ctx.bindings.get("item"))
            r = evaluate(arg["satisfies"], sub)
            if op == "each_any" and r:
                return OK
            if op == "each" and not r:
                failures.append(f"{label}: {r.reason}")
        if op == "each_any":
            return _fail(f"no item in {arg['in']} satisfied the condition")
        return OK if not failures else _fail("; ".join(failures))

    if op == "any_in":
        coll = ctx.resolve(arg["collection"])
        if not isinstance(coll, list):
            return _fail(f"{arg['collection']} is not a list")
        for item in coll:
            sub = ctx.bind(item=item, outer=ctx.bindings.get("item"))
            if evaluate(arg["where"], sub):
                return OK
        outer = ctx.bindings.get("item")
        who = outer.get("id") if isinstance(outer, dict) else ""
        return _fail(f"nothing in {arg['collection']} matched{' for ' + str(who) if who else ''}")

    # --- cross-artifact integrity -------------------------------------------
    if op == "refs_resolve":
        list_ref, coll_ref, id_field = arg
        ids = ctx.resolve(list_ref)
        coll = ctx.resolve(coll_ref)
        if not isinstance(ids, list):
            return _fail(f"{list_ref} is not a list")
        if not isinstance(coll, list):
            return _fail(f"{coll_ref} is missing; cannot verify references")
        known = {c.get(id_field) for c in coll if isinstance(c, dict)}
        dangling = [i for i in ids if i not in known]
        if dangling:
            return _fail(f"{list_ref} references unknown {coll_ref} {id_field}(s): {dangling}")
        return OK

    return _fail(f"unknown operator '{op}'")
