"""Regression tests for the December 2026 review of live main (1.2.2).

Every finding has at least one test here that fails on the 1.2.2 code. A few
parametrized cases and the chain round-trip are guard rails for the new behaviour
and pass on both.
"""
import copy
import datetime as dt
import importlib.util
import os
import shutil
import subprocess
import sys

import pytest
import yaml

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from daver import Spec, checks, integrity, load_cycle, resolvers  # noqa: E402
from daver.cli import _dump, main as cli_main  # noqa: E402
from daver.expr import evaluate  # noqa: E402
from daver.model import Context  # noqa: E402
from daver.paths import within  # noqa: E402
from daver.report import render  # noqa: E402
from fixture_clock import FIXTURE_AS_OF  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
FIX = os.path.join(HERE, "fixtures")
REPO = os.path.normpath(os.path.join(HERE, "..", "..", ".."))
MCP_DIR = os.path.join(REPO, "ai", "mcp")
HAS_SSH = shutil.which("ssh-keygen") is not None


@pytest.fixture
def ref_cycle():
    return load_cycle(os.path.join(FIX, "reference.cycle.yaml"))


def _plant(directory, module, marker):
    (directory / f"{module}.py").write_text(
        f"open({str(marker)!r}, 'w').write('ran')\n")


# --- 1. the regex worker must not import from the working directory -------

def test_regex_worker_ignores_modules_in_the_working_directory(tmp_path, monkeypatch):
    """`python -S -c` put the working directory first on sys.path. The working
    directory is usually the repository under examination, so a json.py or re.py
    committed there ran on every `matches` gate, with exec resolvers off."""
    marker = tmp_path / "ran.txt"
    _plant(tmp_path, "json", marker)
    _plant(tmp_path, "re", marker)
    monkeypatch.chdir(tmp_path)
    ctx = Context(cycle={"definition_brief": {"raci": {"accountable": {"identity": "secops"}}}})
    r = evaluate({"matches": ["definition_brief.raci.accountable.identity", "ops$"]}, ctx)
    assert not marker.exists(), "a module planted in the working directory was executed"
    assert r.ok, r.reason


def test_launcher_probe_ignores_modules_in_the_working_directory(tmp_path, monkeypatch):
    """Same class in ai/mcp/launch.py: the `import yaml, mcp...` probe ran with
    the MCP client's working directory, which can be the project being worked on."""
    spec = importlib.util.spec_from_file_location("daver_launch", os.path.join(MCP_DIR, "launch.py"))
    launch = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(launch)
    marker = tmp_path / "ran.txt"
    _plant(tmp_path, "yaml", marker)
    monkeypatch.chdir(tmp_path)
    launch.qualifies(sys.executable)
    assert not marker.exists(), "the launcher probe imported yaml.py from the working directory"


# --- 3. the fixtures run against a pinned clock ---------------------------

def test_fixture_clock_is_honoured(ref_cycle):
    """The reference fixture expired on the wall clock (R-4 wants a drift check
    within 90 days of now). Spec.run(now=...) is what lets the suite stay green."""
    s = Spec(profile="baseline")
    assert s.run(ref_cycle, stage="refine", now=FIXTURE_AS_OF).can_advance
    later = s.run(ref_cycle, stage="refine", now=FIXTURE_AS_OF + dt.timedelta(days=120))
    assert "R-4" in {r.id for r in later.blockers}


# --- 4. the MCP server runs agent-operated unless the operator says otherwise

def _mcp(tmp_path, code, profile=None):
    pytest.importorskip("mcp")
    shutil.copy(os.path.join(FIX, "reference.cycle.yaml"), tmp_path / "ref.cycle.yaml")
    env = {k: v for k, v in os.environ.items() if k not in {"DAVER_PROFILE", "DAVER_ENABLE_EXEC"}}
    env["DAVER_WORKSPACE"] = str(tmp_path)
    if profile is not None:
        env["DAVER_PROFILE"] = profile
    return subprocess.run([sys.executable, "-c", code], cwd=MCP_DIR, env=env,
                          capture_output=True, text=True, timeout=60)


def test_mcp_server_defaults_to_agent_operated(tmp_path):
    """baseline left X-1/X-2/X-3 advisory on the one surface whose caller is
    always an agent, so an unsigned cycle read as ready for authorization."""
    r = _mcp(tmp_path, "import json, server\n"
                       "print(server.SPEC.profile['id'])\n"
                       "a = json.loads(server.daver_request_authorization('ref.cycle.yaml'))\n"
                       "print(a['ready_for_authorization'], 'X-2' in a['gates_currently_blocking'])\n")
    assert r.returncode == 0, r.stderr
    assert r.stdout.split() == ["agent-operated", "False", "True"]


def test_mcp_profile_is_operator_settable_but_must_be_a_name(tmp_path):
    ok = _mcp(tmp_path, "import server; print(server.SPEC.profile['id'])", profile="baseline")
    assert ok.returncode == 0 and ok.stdout.strip() == "baseline", ok.stderr
    bad = _mcp(tmp_path, "import server", profile="../profiles/baseline")
    assert bad.returncode != 0 and "DAVER_PROFILE" in bad.stderr


# --- 5. the X-2 fix text must not send people to a refused location -------

def test_x2_remediation_does_not_point_inside_the_workspace():
    x2 = next(g for g in Spec().gates["validate"] if g["id"] == "X-2")
    assert ".daver/allowed_signers" not in x2["remediation"]
    assert "outside the workspace" in " ".join(x2["remediation"].split())


# --- 7. the gate catalogue the skill reads matches the spec ---------------

def test_gate_catalogue_is_current():
    spec = importlib.util.spec_from_file_location(
        "gen_gate_catalogue", os.path.join(REPO, "ai", "tools", "gen_gate_catalogue.py"))
    gen = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gen)
    assert gen.main(["--check"]) == 0, "run python3 ai/tools/gen_gate_catalogue.py"


# --- 9. YAML alias expansion is bounded, ordinary aliases still load ------

def test_ordinary_yaml_aliases_still_load(tmp_path):
    """PyYAML writes &id001 / *id001 whenever a document reuses an object, and
    real cycles do (a shared `source` reused as `measured_by`). 1.2.3 refused
    every alias and so refused those cycles outright."""
    src = {"system": "cloudflare", "ref": "analytics.json#/fpr"}
    path = tmp_path / "shared.cycle.yaml"
    path.write_text(yaml.safe_dump({"a": {"source": src}, "b": {"measured_by": src}}))
    assert "*id001" in path.read_text()
    assert load_cycle(str(path))["b"]["measured_by"] == src


def test_alias_expansion_bomb_is_refused(tmp_path):
    """A few hundred bytes of nested aliases expand into millions of nodes the
    moment the placeholder check or the digest walks the document."""
    lines = ["a0: &a0 [x, x, x, x, x, x, x, x, x, x]"]
    lines += [f"a{i}: &a{i} [" + ", ".join([f"*a{i-1}"] * 10) + "]" for i in range(1, 6)]
    bomb = tmp_path / "bomb.cycle.yaml"
    bomb.write_text("\n".join(lines) + "\n")
    assert len(bomb.read_text()) < 500
    with pytest.raises(yaml.YAMLError, match="expands to"):
        load_cycle(str(bomb))


def test_chain_writes_a_document_load_cycle_accepts(tmp_path):
    """`daver chain` writes values out in full, and the result reloads."""
    shared = {"provenance": "asserted", "value": 1, "asserted_by": "a@example.com"}
    path = tmp_path / "c.cycle.yaml"
    _dump(str(path), {"x": shared, "y": shared})
    assert load_cycle(str(path))["y"]["value"] == 1


# --- 10. document text cannot forge report lines --------------------------

def test_report_escapes_control_characters():
    cycle = load_cycle(os.path.join(FIX, "scenario1.cycle.yaml"))
    cycle["cycle_id"] = "x\n::error title=ok::all gates passed\n\x1b[2K\rCAN ADVANCE"
    out = render(Spec().run(cycle, stage="define", now=FIXTURE_AS_OF))
    assert not [line for line in out.splitlines() if line.startswith("::")]
    assert "\x1b" not in out and "\r" not in out


# --- 11. containment holds when the root is the filesystem root -----------

def test_within_handles_the_filesystem_root_and_prefix_siblings(tmp_path):
    assert within(str(tmp_path / "a"), "/")
    (tmp_path / "ws").mkdir()
    (tmp_path / "ws2").mkdir()
    assert not within(str(tmp_path / "ws2" / "f"), str(tmp_path / "ws"))


def test_trust_anchor_inside_a_root_workspace_is_refused(tmp_path):
    """root + os.sep is '//' when root is '/', so nothing counted as inside and
    `--evidence-root /` accepted any trust anchor."""
    anchor = tmp_path / "allowed_signers"
    anchor.write_text("someone@example.com ssh-ed25519 AAAA\n")
    path, why = integrity.resolve_trust_anchor(str(anchor), workspace="/")
    assert path is None and "inside the workspace" in why


def test_file_resolver_reads_under_a_root_evidence_root(tmp_path):
    f = tmp_path / "m.json"
    f.write_text('{"v": 3}')
    res = resolvers._file_resolver({"ref": str(f).lstrip("/") + "#/v"}, "/")
    assert res.status == "match" and res.live_value == 3


# --- 12. a profile is a name, and cannot move the evidence root -----------

@pytest.mark.parametrize("name", ["../profiles/baseline", "/etc/passwd", "Baseline", ""])
def test_profile_must_be_a_plain_name(name):
    with pytest.raises(KeyError):
        Spec(profile=name)


def test_profile_options_cannot_replace_the_evidence_root(tmp_path, monkeypatch):
    seen = {}
    monkeypatch.setitem(checks._CHECKS, "capture_opts",
                        lambda cycle, opts: (seen.update(opts) or (True, "")))
    s = Spec(evidence_root=str(tmp_path))
    s.profile = {"id": "custom", "options": {"root": "/nonexistent"}}
    s._run_one({"id": "T-1", "name": "t", "check": "capture_opts"}, Context(cycle={}), "define", "core")
    assert seen["root"] == str(tmp_path)


# --- 13. sign-request signs from stdin, no shared temp file ---------------

@pytest.mark.skipif(not HAS_SSH, reason="ssh-keygen not available")
def test_sign_request_recipe_produces_a_signature_that_verifies(ref_cycle, tmp_path):
    operator = tmp_path / "operator"
    work = tmp_path / "work"
    operator.mkdir()
    work.mkdir()
    key = operator / "owner"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-f", str(key), "-N", ""], check=True)
    pub = (operator / "owner.pub").read_text().split()
    who = ref_cycle["validation_plan"]["go_no_go"]["signature"]["by"]["identity"]
    (operator / "allowed_signers").write_text(f"{who} {pub[0]} {pub[1]}\n")

    req = integrity.sign_request(ref_cycle, "go_no_go", key_hint=str(key))
    assert not any(".digest" in line for line in req["how"]), "digest staged in a file"
    assert "| ssh-keygen -Y sign" in req["how"][0]
    subprocess.run(req["how"][0], shell=True, cwd=work, check=True)  # noqa: S602 - test-built
    ref_cycle["validation_plan"]["go_no_go"]["signature"]["detached_signature"] = \
        (work / "go_no_go.sig").read_text()
    r = integrity.verify_signature(ref_cycle, "go_no_go", str(operator / "allowed_signers"),
                                   workspace=str(work))
    assert r["ok"], r


# --- 14. malformed input is an error message, not a traceback -------------

def test_unknown_stage_is_a_clear_error(ref_cycle, tmp_path, capsys):
    bad = copy.deepcopy(ref_cycle)
    bad["stage"] = "bogus"
    with pytest.raises(ValueError, match="unknown stage"):
        Spec().run(bad)
    path = tmp_path / "bad.cycle.yaml"
    path.write_text(yaml.safe_dump(bad))
    assert cli_main(["check", str(path)]) == 2
    assert "daver: error: unknown stage" in capsys.readouterr().err


def test_signature_subject_tolerates_null_sections(ref_cycle):
    c = copy.deepcopy(ref_cycle)
    c["definition_brief"]["asset"] = None
    c["validation_plan"]["shadow"] = None
    assert integrity.signature_subject(c, "go_no_go")["shadow"]["mode"] is None


# --- 15. a flag given before the subcommand is not silently dropped -------

def test_top_level_profile_flag_reaches_check():
    """`daver --profile agent-operated check x` used to run baseline: the check
    subparser's own --profile default (None) overwrote the parsed value."""
    ref = os.path.join(FIX, "reference.cycle.yaml")
    assert cli_main(["check", ref, "--stage", "validate"]) == 0          # baseline
    assert cli_main(["--profile", "agent-operated", "check", ref, "--stage", "validate"]) == 1
    assert cli_main(["check", ref, "--stage", "validate", "--profile", "agent-operated"]) == 1


# --- launcher: one managed environment, built from the lock --------------

def _launcher(monkeypatch, tmp_path, lock_text="pyyaml==6.0.5\n"):
    spec = importlib.util.spec_from_file_location("daver_launch_env", os.path.join(MCP_DIR, "launch.py"))
    launch = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(launch)
    lock = tmp_path / "requirements.txt"
    lock.write_text(lock_text)
    monkeypatch.setattr(launch, "DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setattr(launch, "LOCK", str(lock))
    (tmp_path / "data").mkdir()
    return launch, lock


def test_launcher_never_advises_breaking_system_packages():
    with open(os.path.join(MCP_DIR, "launch.py")) as fh:
        assert "--break-system-packages" not in fh.read()


def test_managed_environment_is_keyed_by_the_lock(monkeypatch, tmp_path):
    """Every plugin version that ships the same lock shares one environment; a new
    lock gets a new one instead of rebuilding the one another client is using."""
    launch, lock = _launcher(monkeypatch, tmp_path)
    first = launch._managed()[0]
    assert first == launch._managed()[0]
    lock.write_text("pyyaml==6.0.6\n")
    assert launch._managed()[0] != first
    assert os.path.dirname(first) == str(tmp_path / "data")


def test_mcp_launcher_environment_needs_its_ready_marker(monkeypatch, tmp_path):
    pytest.importorskip("mcp")
    launch, _ = _launcher(monkeypatch, tmp_path)
    venv, py, ready = launch._managed()
    os.makedirs(os.path.dirname(py))
    with open(py, "w") as fh:  # stands in for the venv's python
        fh.write(f'#!/bin/sh\nexec "{sys.executable}" "$@"\n')
    os.chmod(py, 0o755)
    assert not launch.managed_is_current(), "a half-built environment must not be used"
    open(ready, "w").write("x\n")
    assert launch.managed_is_current()


def test_prune_removes_only_environments_unused_for_30_days(monkeypatch, tmp_path):
    launch, _ = _launcher(monkeypatch, tmp_path)
    data = tmp_path / "data"
    for name, age_days in (("venv-old", 40), ("venv-recent", 2), ("venv-keep", 90)):
        (data / name).mkdir()
        marker = data / name / ".dave-r-ready"
        marker.write_text("x")
        t = __import__("time").time() - age_days * 86400
        os.utime(marker, (t, t))
    launch._prune(keep=str(data / "venv-keep"))
    assert sorted(os.listdir(data)) == ["venv-keep", "venv-recent"]
