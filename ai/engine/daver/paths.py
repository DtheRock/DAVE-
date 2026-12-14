"""One containment test, shared by every boundary in the engine.

The cycle-path check, the file resolver and the trust-anchor check each used to
spell this as `path == root or path.startswith(root + os.sep)`. That breaks when
root is the filesystem root: root + os.sep is "//", so nothing counts as inside.
For the file resolver that failed closed; for the trust anchor it failed open,
because "not inside the workspace" is the condition for trusting an anchor.
"""
from __future__ import annotations

import os


def within(path: str, root: str) -> bool:
    """True if `path` resolves to `root` or somewhere below it."""
    rp, rr = os.path.realpath(path), os.path.realpath(root)
    try:
        return os.path.commonpath([rp, rr]) == rr
    except ValueError:  # different drives on Windows
        return False
