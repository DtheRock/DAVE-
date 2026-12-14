"""Human-readable rendering of a gate run."""
from __future__ import annotations

import re

from .gates import CycleReport

TICK, CROSS, WARN = "PASS", "BLOCK", "WARN"

_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def clean(value) -> str:
    """Make a document-supplied string safe to print on one line.

    Cycle ids, scopes and gate reasons carry text from the document under
    examination. Printed raw, a newline followed by `::error::` becomes a GitHub
    Actions annotation, and ANSI escapes can repaint the verdict line. Control
    characters are shown escaped instead; the exit code was never affected.
    """
    return _CONTROL.sub(lambda m: m.group().encode("unicode_escape").decode("ascii"),
                        str(value))


def render(rep: CycleReport, verbose: bool = False) -> str:
    out = []
    head = (f"DAVE+R cycle {clean(rep.cycle_id)}  |  adapter {clean(rep.adapter)}  |  "
            f"stage {clean(rep.stage)}")
    out.append(head)
    out.append("=" * len(head))
    c = rep.to_dict()["counts"]
    verdict = "CAN ADVANCE" if rep.can_advance else f"BLOCKED ({len(rep.blockers)} gate(s))"
    out.append(f"{verdict}   passed {c['passed']}/{c['total']}, blocking {c['blocking']}, "
               f"advisory {c['advisory']}, n/a {c['not_applicable']}")
    out.append("")
    if rep.not_applicable:
        out.append("NOT APPLICABLE (held only because there was nothing to check, "
                   "not evidence of safety)")
        out.append("-" * 14)
        out.append("  " + ", ".join(clean(r.id) for r in rep.not_applicable))
        out.append("")

    if rep.blockers:
        out.append("BLOCKING")
        out.append("-" * 8)
        for r in rep.blockers:
            tag = f" [new in spec {r.added_in}]" if r.added_in else ""
            src = "" if r.source == "core" else f" ({clean(r.source)})"
            out.append(f"{CROSS} {clean(r.id)} {clean(r.name)}{src}{clean(tag)}")
            out.append(f"      why: {clean(r.reason)}")
            out.append(f"      fix: {clean(' '.join(r.remediation.split()))}")
            out.append("")

    if rep.advisories:
        out.append("ADVISORY")
        out.append("-" * 8)
        for r in rep.advisories:
            out.append(f"{WARN} {clean(r.id)} {clean(r.name)}")
            out.append(f"      why: {clean(r.reason)}")
            out.append("")

    if verbose:
        out.append("PASSED")
        out.append("-" * 6)
        for r in rep.passed:
            out.append(f"{TICK} {clean(r.id)} {clean(r.name)}")
    return "\n".join(out)
