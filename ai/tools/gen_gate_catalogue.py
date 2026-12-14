#!/usr/bin/env python3
"""Generate the gate catalogue from the spec, so docs can never drift from gates.

    python3 ai/tools/gen_gate_catalogue.py           # rewrite the catalogue
    python3 ai/tools/gen_gate_catalogue.py --check   # exit 1 if it is out of date

--check is what keeps the promise above: a test runs it, so a gate change that
forgets to regenerate the catalogue fails the build instead of shipping a skill
reference that describes last month's gates.
"""
import os
import sys
import textwrap

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.normpath(os.path.join(HERE, "..", ".."))
CATALOGUE = os.path.join(REPO, "skills", "dave-r", "references", "gates.md")

sys.path.insert(0, os.path.join(REPO, "ai", "engine"))
from daver import STAGES, Spec  # noqa: E402


def wrap(t, indent="  "):
    t = " ".join((t or "").split())
    return textwrap.fill(t, 88, initial_indent=indent, subsequent_indent=indent) if t else ""


def emit(g, stage_label):
    new = f"  **(new in spec {g['added_in']})**" if g.get("added_in") else ""
    sev = g.get("severity", "blocking")
    out = [f"### {g['id']} - {g['name']}", f"`{sev}` · {stage_label}{new}", ""]
    if g.get("rationale"):
        out += [wrap(g["rationale"], ""), ""]
    out += [f"**Fix:** {' '.join(g.get('remediation','').split())}", ""]
    return "\n".join(out)


def build() -> str:
    s = Spec()
    L = ["# Gate catalogue", "",
         "Generated from `spec/gates/` and `spec/adapters/`. Do not edit by hand.", "",
         f"{sum(len(v) for v in s.gates.values())} core gates across five stages, plus "
         f"{sum(len(a.get('gates',[])) for a in s.adapters.values())} adapter gates.", ""]
    for st in STAGES:
        L += [f"## {st.capitalize()}", ""]
        for g in s.gates[st]:
            L.append(emit(g, st))
    for a in s.adapters.values():
        if not a.get("gates"):
            continue
        L += [f"## Adapter: {a['name']}", ""]
        for g in a["gates"]:
            L.append(emit(g, a["id"]))
    return "\n".join(L).rstrip() + "\n"


def main(argv) -> int:
    text = build()
    if "--check" in argv:
        with open(CATALOGUE) as fh:
            if fh.read() == text:
                print(f"{os.path.relpath(CATALOGUE, REPO)} is current")
                return 0
        print(f"{os.path.relpath(CATALOGUE, REPO)} is out of date; run "
              f"python3 ai/tools/gen_gate_catalogue.py", file=sys.stderr)
        return 1
    with open(CATALOGUE, "w") as fh:
        fh.write(text)
    print(f"wrote {os.path.relpath(CATALOGUE, REPO)}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
