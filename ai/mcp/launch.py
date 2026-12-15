#!/usr/bin/env python3
"""Launcher for the dave-r MCP server. Installs nothing by hand, asks nothing.

server.py needs pyyaml and mcp<2. Nothing on a machine guarantees either, and the
usual answers each break something: a system python3 is often PEP 668 protected
and refuses `pip install`; a venv inside the plugin folder is lost on every update,
because clients keep one folder per plugin version; a hardcoded path breaks on the
next machine.

So the launcher owns its environment, per user, outside the plugin folder:

    $DAVER_DATA_DIR, else $XDG_DATA_HOME/dave-r, else ~/.local/share/dave-r
        venv-<lock hash>/     built on first start from ai/mcp/requirements.txt

That file is the same hash-pinned lock CI installs. It is installed with
--require-hashes and binary wheels only, so what runs on a laptop is what CI
tested, and nothing from PyPI executes at install time. The directory is named
after the lock's hash: every plugin version and every client on the machine that
ships the same lock shares one environment, a release that changes the lock gets
a new one on its next start, and two clients briefly on different releases do not
rebuild each other's. Environments unused for 30 days are removed when a new one
is built.

Order: an activated venv or a .venv/ in a source checkout (someone developing),
then the managed environment, building it if it is missing or stale. Only if that
cannot be built (no Python 3.11+, no network on first start) does it fall back to
any interpreter that already has both packages.

Stdlib only, deliberately: this file runs under interpreters that have neither
package. Nothing goes to stdout before the exec, which belongs to the MCP protocol.

    python3 ai/mcp/launch.py --provision    build or verify the environment, then exit
"""
import fcntl
import hashlib
import os
import shutil
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
SERVER = os.path.join(HERE, "server.py")
LOCK = os.path.join(HERE, "requirements.txt")
REPO_ROOT = os.path.dirname(os.path.dirname(HERE))  # ai/mcp -> ai -> repo/plugin root

DATA_DIR = os.environ.get("DAVER_DATA_DIR") or os.path.join(
    os.environ.get("XDG_DATA_HOME") or os.path.expanduser("~/.local/share"), "dave-r")
STALE_DAYS = 30

# mcp 2.x renamed FastMCP to MCPServer; server.py has not been migrated. Probing
# this exact module, not just `import mcp`, is what correctly disqualifies an
# interpreter that has mcp 2.x installed instead of the pinned <2 range.
PROBE = "import yaml, mcp.server.fastmcp"
# The pinned set (jsonschema 4.26, rpds-py) needs 3.11 or newer.
BASE_PROBE = "import sys, venv; sys.exit(0 if sys.version_info >= (3, 11) else 1)"

SYSTEM = [sys.executable, "python3", "python3.14", "python3.13", "python3.12",
          "python3.11", "/opt/homebrew/bin/python3", "/usr/local/bin/python3",
          "/usr/bin/python3", "/opt/anaconda3/bin/python3"]


def _log(msg):
    sys.stderr.write(f"dave-r MCP launcher: {msg}\n")
    sys.stderr.flush()


def _run(cmd, timeout):
    # cwd=HERE, not the caller's directory: `python -c` puts the working directory
    # first on sys.path, and an MCP client may start this launcher from the project
    # it is working on. A yaml.py there would otherwise run on import.
    try:
        return subprocess.run(cmd, cwd=HERE, capture_output=True, timeout=timeout).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def qualifies(python_path):
    # Not -I: that would also hide user-site installs (pip install --user) that
    # server.py itself can import, and disqualify a working interpreter.
    return _run([python_path, "-c", PROBE], 10)


def _resolved(names):
    # Probe and exec the path as found, never its realpath: a venv's bin/python3
    # only activates its site-packages when invoked through that symlink, and the
    # interpreter it points to shares its realpath. Dedup by the literal path only.
    seen = set()
    for name in names:
        path = name if os.path.isabs(name) else shutil.which(name)
        if path and os.path.exists(path) and path not in seen:
            seen.add(path)
            yield path


def _dev_candidates():
    if os.environ.get("VIRTUAL_ENV"):
        yield os.path.join(os.environ["VIRTUAL_ENV"], "bin", "python3")
    for dirname in (".venv", "venv"):
        for binname in ("python3", "python"):
            yield os.path.join(REPO_ROOT, dirname, "bin", binname)


def _lock_digest():
    with open(LOCK, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def _managed():
    """(venv dir, its python, its 'built and verified' marker) for the current lock."""
    venv = os.path.join(DATA_DIR, "venv-" + _lock_digest()[:16])
    return venv, os.path.join(venv, "bin", "python3"), os.path.join(venv, ".dave-r-ready")


def managed_is_current():
    _, py, ready = _managed()
    if not (os.path.exists(ready) and qualifies(py)):
        return False
    os.utime(ready)  # last used; what pruning goes by
    return True


def _prune(keep):
    cutoff = STALE_DAYS * 86400
    for name in os.listdir(DATA_DIR):
        path = os.path.join(DATA_DIR, name)
        if not name.startswith("venv-") or path == keep:
            continue
        ready = os.path.join(path, ".dave-r-ready")
        try:
            age = os.path.getmtime(ready if os.path.exists(ready) else path)
        except OSError:
            continue
        if age < time.time() - cutoff:
            shutil.rmtree(path, ignore_errors=True)


def provision():
    """Build the environment for the current lock. Returns its python or None."""
    os.makedirs(DATA_DIR, mode=0o700, exist_ok=True)
    venv, py, ready = _managed()
    # Two clients can start the server at the same moment; one builds, the other
    # waits and then finds it ready.
    with open(os.path.join(DATA_DIR, ".provision.lock"), "w") as guard:
        fcntl.flock(guard, fcntl.LOCK_EX)
        if managed_is_current():
            return py
        base = next((p for p in _resolved(SYSTEM) if _run([p, "-I", "-c", BASE_PROBE], 10)), None)
        if base is None:
            _log("no Python 3.11 or newer found to build the environment from")
            return None
        _log(f"building {venv} from {base} (first start for this lock)")
        steps = [
            ("venv", [base, "-m", "venv", "--clear", venv], 120),
            ("pip install", [py, "-I", "-m", "pip", "install", "--require-hashes",
                             "--only-binary", ":all:", "--no-input",
                             "--disable-pip-version-check", "--quiet", "-r", LOCK], 600),
        ]
        for name, cmd, timeout in steps:
            try:
                # Output to stderr: stdout is the MCP channel once the server runs.
                code = subprocess.run(cmd, cwd=HERE, stdout=sys.stderr, stderr=sys.stderr,
                                      timeout=timeout).returncode
            except (OSError, subprocess.SubprocessError) as e:
                code = e
            if code != 0:
                _log(f"{name} failed: {code}")
                return None
        if not qualifies(py):
            _log("environment built but pyyaml and mcp<2 do not import from it")
            return None
        with open(ready, "w") as fh:
            fh.write(_lock_digest() + "\n")
        _prune(keep=venv)
        return py


def choose():
    for path in _resolved(_dev_candidates()):
        if qualifies(path):
            return path
    if managed_is_current():
        return _managed()[1]
    built = provision()
    if built:
        return built
    for path in _resolved(SYSTEM):
        if qualifies(path):
            _log(f"using {path}, which already has the packages but is not the pinned set")
            return path
    return None


def main(argv):
    if "--provision" in argv:
        path = provision()
        if path:
            _log(f"ready: {path}")
        return 0 if path else 1
    path = choose()
    if path:
        os.execv(path, [path, SERVER])
    _log("could not find or build a Python environment with pyyaml and mcp<2.\n"
         "Building one needs Python 3.11 or newer and network access to PyPI on the\n"
         "first start (python.org or Homebrew Python on macOS; Intel Macs also need a\n"
         "Rust toolchain, as cryptography no longer ships Intel wheels). Or point\n"
         "VIRTUAL_ENV at a venv made with:\n"
         "  pip install --require-hashes -r ai/mcp/requirements.txt\n"
         "See ai/INSTALL.md.")
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
