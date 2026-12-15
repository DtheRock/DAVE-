# Changelog

All notable changes to the DAVE+R Framework. Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
this project uses [semantic versioning](https://semver.org/) as defined in the framework's
own Versioning section.

---

## [1.2.4] - 2026-12-15

### Fixed

- **Cycles that reuse a value stopped loading (high).** 1.2.3 refused every YAML alias
  to stop alias-expansion bombs. PyYAML writes `&id001` / `*id001` whenever a document
  reuses an object, and real cycles do (a shared `source` reused as `measured_by`), so
  those cycles failed with "YAML alias ... is not accepted". Aliases load again; a
  document is refused only if it would expand past 100,000 nodes once every alias is
  followed.

### Changed

- **The MCP server sets up its own Python environment.** Until now the launcher looked
  for an interpreter that already had `pyyaml` and `mcp<2`, and when none did it told
  the user to install them, including with `--break-system-packages`, or to make a venv
  inside the plugin folder, which every plugin update replaces. Now, on first start, it
  builds an environment under `~/.local/share/dave-r/` from `ai/mcp/requirements.txt`
  and reuses it until a release changes that file. Nothing to install by hand. It needs
  Python 3.11+ and network access to PyPI the first time; `launch.py --provision` does
  it ahead of time.
- **One dependency lock for CI and users.** `ai/mcp/requirements.txt` is now resolved
  for macOS and Linux, x86_64 and arm64, Python 3.11 to 3.14 (Intel macOS excepted:
  cryptography no longer ships Intel wheels), and installed with `--require-hashes` and
  binary wheels only. CI builds the environment with the launcher on Ubuntu and macOS,
  Python 3.11 and 3.14.
- Hand-configured MCP clients should point at `ai/mcp/launch.py`, not `server.py`.

## [1.2.3] - 2026-12-15

A review of live `main` found fifteen issues: one that let a repository run its own code
during a plain `daver check`, a fixture that had quietly turned CI red, an MCP server that
judged agents by the profile meant for humans, and a set of smaller boundary, packaging and
dependency gaps. Every one has a regression test that fails on 1.2.2. One behaviour change:
the MCP server now runs `agent-operated` by default.

### Security

- **A repository could run code during `daver check` (high).** The regex worker added
  in 1.2.2 ran `python -S -c`, which puts the working directory first on `sys.path`. The
  working directory is usually the repository under examination, so a `json.py` or
  `re.py` committed there ran on every `matches` gate (D-2 and D-5 among them), with exec
  resolvers off. The worker now runs isolated (`-I`). A harmless `json.py` in a project
  also broke those gates with "gate evaluation error"; that is fixed by the same change.
- **Same class in the MCP launcher (medium).** `ai/mcp/launch.py` probed interpreters with
  `python -c "import yaml, mcp..."` from the client's working directory. It now probes from
  its own directory.
- **Containment failed open at the filesystem root (low).** Three boundaries spelled
  "inside" as `startswith(root + "/")`, which matches nothing when root is `/`; with
  `--evidence-root /` any trust anchor was accepted. One shared `within()` check now.
- **A profile name was a path (low).** `--profile ../../x` loaded any YAML as a profile,
  and a profile's `options.root` could replace the evidence root the trust-anchor check
  compares against. Profile names are now plain names, and the caller's root always wins.
- **`daver --profile agent-operated check` ran baseline (medium).** The `check`
  subcommand's own `--profile` default overwrote the value given before the subcommand;
  same for `--evidence-root` and `--allow-exec-resolvers`. Subcommand options no longer
  carry a default that can shadow the top-level flag.
- **YAML aliases are refused in cycle documents (low).** A 467-byte document of nested
  aliases took 8 seconds to check and each extra 52 bytes multiplied that by ten.
- **Document text is escaped in reports (low).** A `cycle_id` with a newline and
  `::error::` printed a GitHub Actions annotation; ANSI escapes could repaint the verdict
  line. Exit codes were never affected.
- **`sign-request` signs from stdin (low).** The recipe wrote the digest to a fixed
  `/tmp/<subject>.digest` first, which another user on a shared machine could swap before
  signing.
- **Pinned MCP dependencies refreshed.** `ai/mcp/requirements.txt` (CI only) moves to
  mcp 1.30.0, pyjwt 2.15.1 and certifi 2026.11.20, clearing the published advisories
  against the previous pins. The stdio server does not use the HTTP, OAuth or JWT code
  those advisories cover.
- **Release workflow** passes step outputs through `env` and checks the plugin name and
  version shape before using them.

### Fixed

- **The reference fixture expired (high, CI).** R-4 wants a drift check within 90 days,
  and the fixture's is dated 2026-08-15, so since mid-November four tests and the
  "Fixtures still behave" step failed on every run. `Spec.run()` takes an optional `now`
  (library only; the CLI and MCP server always use the real clock), and the fixtures run
  as of the date in `ai/engine/tests/fixtures/AS_OF`. The signing demo dates its own copy.
- **X-2's fix text pointed at a refused location.** It said to add the key to
  `.daver/allowed_signers`, inside the workspace, which has been refused since 1.1.1.
  `ai/INSTALL.md` now shows how CI reads the anchor from `main` into `$RUNNER_TEMP`.
- **The gate catalogue had drifted** (X-1..X-3 still under Execute, the old D-3 text) and
  its generator crashed on a stale path. Fixed, regenerated, and a test now fails when the
  catalogue is out of date.
- **Release zip.** The plugin is now built with `git archive` and `.gitattributes`, so it
  carries committed plugin files only. Before, `zip -r .` would have packed both
  committed `.plugin` files (23 MB) into the next release. Those two files are no longer
  tracked; release artifacts belong on GitHub Releases.
- A cycle with an unknown `stage`, or `asset`/`shadow` set to null, now gets an error
  message instead of a traceback.

### Changed

- **The MCP server runs `agent-operated` by default**, set with `DAVER_PROFILE`. Its
  caller is always an agent, and on `baseline` X-2 was advisory, so
  `daver_request_authorization` reported an unsigned cycle as ready. The profile is an
  environment setting, never a tool argument, so an agent cannot pick its own.

## [1.2.2] - 2026-08-30

A fresh audit of the whole AI layer (engine, schemas, CLI, spec) found eight real gaps,
from a High-severity one where the signature gate could evaluate a full stage after the
decision it is meant to gate had already been acted on, down to a documentation nit. All
eight are fixed here, each backed by a new regression test confirmed to fail on the
prior code and pass on the fix.

### Fixed

- **X-1/X-2/X-3 evaluated a full stage too late (high).** `integrity.yaml` bucketed its
  gates to `stage: execute` at the file level, so the cryptographic signature check
  (X-2) never ran until after `validate` - the stage where the go/no-go decision (V-11)
  is actually recorded - had already come and gone. Moved to `stage: validate`;
  cumulative checking still covers `execute`/`refine`.
- **D-3 checked one guardrail's sign but not the other's (medium).** `false_positive_tolerance`
  was checked for `> 0`; `latency_budget_ms` was only checked for existence, so `0` or a
  negative budget passed silently. Added the matching `gt` check.
- **CLI's `--evidence-root` had no default, silently disabling the F-1 trust-anchor
  check (medium).** `resolve_trust_anchor(workspace=None)` skipped the
  inside-workspace containment check entirely when the flag was omitted, instead of
  applying it against the working directory. Now defaults to `os.getcwd()`, matching
  `resolvers.evidence_root()`'s own fallback.
- **The `matches` operator's ReDoS guard bounded input length, not worst-case regex
  complexity (low-medium).** A pathological pattern still ran unbounded past a few dozen
  characters. `matches` now runs the match in a worker subprocess under a real
  `subprocess.run(..., timeout=1.0)` - an OS-enforced bound, unlike the thread-and-join
  or third-party `regex(timeout=...)` approaches tried and rejected first (both failed
  to actually bound worst-case time under CPython's GIL).
- **`lint()`'s dangling-reference check missed capitalized typos (low).** Only an
  all-lowercase unresolvable root was flagged; `Definition_brief.foo` silently became a
  runtime string literal instead of failing the build. Dropped the case restriction.
- **`_adapter_gate_stage` inferred a gate's stage via a bare substring search (low).**
  An incidental match inside a regex or prose string could misfile a gate's stage.
  Replaced with a structural walk that only collects real reference-shaped strings.
- **5 of 8 JSON schemas did not set `additionalProperties: false` (low).** Added to
  every object-level schema with an explicit `properties` key across `adapter`,
  `common`, `definition-brief`, `exception-register`, `refinement-log`; genuinely
  open-ended fields (a gate's `assert` DSL blob) were left alone. A typo'd key is now
  caught instead of silently ignored.
- **Exec-resolver argv-allowlist comments overstated the safety boundary
  (informational).** Docstrings in `resolvers.py` now say plainly that the allowlist is
  one layer, not the boundary itself - it cannot vet an arbitrary attacker-planted
  binary. No behavior change.

Also: `ai/INSTALL.md` and `ai/README.md`'s test-count comments corrected from 123 to
146 (16 new regression tests added for this round). 146 tests pass; spec lint clean;
the reference cycle still `CAN ADVANCE` under `baseline` and still blocks on X-2 under
`agent-operated` at `--stage refine`.

## [1.2.1] - 2026-08-29

A live cycle got an accountable owner stuck: D-3 requires a numeric `latency_budget_ms`,
the owner said "I am not sure" and then "calculate it yourself," and the skill just
repeated the question. D-3 cannot be waived - V-5 later checks the measured latency
delta against exactly that number, so a hollow D-3 would just relocate the same
unenforceable promise downstream - but nothing told the agent it was allowed to help,
or gave it an honest way to record a genuine gap instead of stalling.

### Fixed

- **Guardrails were being treated like measured evidence, and a gap had no transparent
  form (medium).** `SKILL.md`'s "one rule that matters most" said "do not estimate, do
  not infer a plausible number" with no scope on it, even though `evidence.md` has
  always classified guardrails (`latency_budget_ms`, `false_positive_tolerance`) as
  judgement calls an agent may draft for human confirmation - the same
  discover-then-confirm pattern already used for observed values. And when a human
  genuinely can't commit to one, the framework already has the mechanism for that -
  `unmeasured`, the same marker D-0 already tells agents to use for any unresolved
  required field - but `evidence.md` described it as scoped to "evidence," which
  undersold it. `SKILL.md` and both `evidence.md` copies now say both things plainly,
  with a worked example: ask what the human would notice, ask their rough baseline,
  propose a number with the reasoning attached, record it `asserted` once they confirm;
  if they still can't, mark it `unmeasured` with a `note` on what was tried, say
  plainly which gates stay blocked, and move on to whatever the cycle doesn't need it
  for - not a repeated question.
- **An unmeasured value's `note` never reached the human (low, but the point of the fix
  above).** `daver_check`, `daver_check_json`, `daver_next_actions` and the CLI all
  render `GateResult.reason`, built in `expr.py` - and every unmeasured-related reason
  string discarded the value's `note`, even when an agent had written a careful
  explanation of what it tried. `exists`, `provenance_in` and the `lt`/`lte`/`gt`/`gte`
  family now append the note when one is present, at the single place all of them
  construct that message - so "transparent, not a silent block" reaches the CLI, the
  skill and the MCP server identically, with no server-side change required.

### Verification

- 129 tests pass (122 prior + 7 new covering note surfacing through `exists`,
  `provenance_in`, and both sides of a `lte` comparison, plus a check that an unrelated
  value's `note` never leaks into an unrelated failure); 1 skipped, unchanged.
- Spec lints clean.
- Confirmed by reading the call path, not by assumption: `ai/mcp/server.py`'s tools all
  call the same `Spec.run()` / `GateResult.reason` the CLI does, so this needed no
  server change to reach the MCP surface.

---

## [1.2.0] - 2026-08-28

Packaged the skill and the MCP server as one installable plugin for Claude Code and
Cowork, instead of two things a visitor had to wire up separately. Building it surfaced
two real bugs that reasoning about the schema would not have caught; both were found by
actually installing the plugin on a real machine and testing what came up, which is the
same discipline this framework asks of everyone else.

### Added

- Plugin: `.claude-plugin/plugin.json` and `marketplace.json`. `claude plugin
  marketplace add` + `claude plugin install dave-r` in Claude Code, or the packaged
  `.plugin` zip in Cowork.
- `ai/mcp/launch.py`: a stdlib-only launcher that probes for a Python interpreter with
  `pyyaml` and `mcp<2` importable, checking a local `.venv`/`venv` first, and execs into
  it - the plugin does not need to know in advance which `python3` on a given machine has
  the right packages.
- `skills/dave-r/SKILL.md` documents which steps have an MCP-tool equivalent and prefers
  calling those when present, falling back to the CLI otherwise. The preference is
  one-directional and lives entirely in the skill's own instructions: the MCP server has
  no concept of the skill to prefer or defer to in return.

### Changed

- Moved the skill from `ai/skills/dave-r/` to `skills/dave-r/`. The plugin schema reads
  skills only from a fixed `skills/*/SKILL.md` at the plugin root, and the plugin root is
  this repository, so there is now exactly one copy of the skill instead of a choice
  between duplicating it or restructuring. `ai/skills/package.sh` and every doc reference
  were updated to match; the standalone `.skill` build still works from the new location.

### Fixed

- **A plugin's own repository, opened as a Claude Code project, registered its MCP
  server twice, once permanently broken (high).** The first cut kept the MCP config at
  the schema's default location, `.mcp.json` at the plugin root. Claude Code auto-loads
  any `.mcp.json` at a project's root as project-scoped config independently of plugin
  loading, and since this plugin's root is this repository's root, opening this checkout
  as a project - not installing it as a plugin - triggered that auto-load too, in a
  context where the plugin substitution variables `${CLAUDE_PLUGIN_ROOT}` and
  `${CLAUDE_PROJECT_DIR}` are not defined. That registered a second `dave-r` server next
  to the working plugin-scoped one, permanently broken, prompting for approval every
  session. Moved the config to `ai/mcp/plugin.mcp.json` and pointed `plugin.json`'s
  `mcpServers` field at it; a file not literally named `.mcp.json` is not auto-loaded, so
  only the plugin-scoped registration exists now. Caught by opening this repository
  itself as a Claude Code project after installing the plugin from it, not by reasoning
  about the schema.
- **`ai/mcp/launch.py` never found the one interpreter that actually had the right
  packages (high).** Its candidate list checked generic interpreter names and a handful
  of hardcoded system paths, but never a virtualenv local to the checkout - the standard
  place, and this guide's own recommendation, for satisfying PEP 668 without touching the
  system Python. Two bugs compounded. First, adding `.venv`/`venv` candidates was not
  enough on its own: every candidate was deduplicated by `os.path.realpath()`, which
  resolves a venv's `bin/python3` symlink to the exact same file as the system
  interpreter that created it, so the venv candidate was discarded as a "duplicate" of
  the system interpreter already tried, and failed, moments before - despite the two
  behaving differently, because only the symlink path triggers Python's own venv
  site-packages activation. Fixed by deduplicating on the literal resolved path instead
  of its realpath. Found live: the plugin installed cleanly and validated cleanly, but
  `claude mcp list` showed the MCP server failing to connect until this was fixed.

### Verification

123 tests pass (`pytest ai/engine/tests`), spec lint clean, the reference cycle reports
CAN ADVANCE, both scenario fixtures correctly report BLOCKED, and the signing demo runs
end to end including tamper detection and the anchor-separation refusal - all unaffected
by the skill's move or the plugin additions. `claude plugin validate . --strict` and
`claude plugin validate .claude-plugin/plugin.json --strict` both pass. Installed for
real with `claude plugin marketplace add` + `claude plugin install dave-r` on a real
machine, then confirmed with a raw MCP `initialize` + `tools/list` handshake against
`ai/mcp/launch.py`, spawned with the exact environment the plugin sets, that all 11 tools
register with correct schemas; `claude mcp list` shows the plugin's MCP server connected
with no config warnings and no duplicate registration. `bash ai/skills/package.sh` still
builds a valid standalone `.skill` zip from the new `skills/dave-r/` location, with every
reference path inside it relative and correct.

## [1.1.3] - 2026-08-28

A second-round audit of 1.1.2 itself (re-verifying the visitor-path fixes rather than
trusting them) found that one of them was wrong. Fixed here; no other changes.

### Fixed

- **The 1.1.2 fix for the MCP install broke it a different way (high).** Pointing
  `ai/INSTALL.md` and `ai/mcp/README.md` at `pip install --require-hashes -r
  ai/mcp/requirements.txt` does install cleanly - but only on the one platform that
  file's hashes were resolved for (linux/x86_64, CPython 3.11, matching CI). On any
  other Python version or OS - a real Mac included - `--require-hashes` correctly
  refuses the install, because a different platform legitimately needs different
  wheels for `cffi`, `pydantic-core`, `rpds-py` and others, with different hashes. Pip
  reports this the same way it would report actual tampering, which is worse than the
  1.1.2 bug it replaced: that one failed everywhere and looked broken, this one fails
  on most platforms and, because the new CI step runs exactly ubuntu-latest + CPython
  3.11, looks green regardless. Both docs now give the portable, unpinned command
  (`pip install pyyaml "mcp<2" jsonschema referencing`); the hash-pinned file stays
  CI-only, with a header explaining why it must not be used as a human install command.
- **`ai/INSTALL.md` and `ai/README.md` said 122 tests (low).** The 1.1.2 commit that
  corrected the prior "84 tests" also added a test, without updating the number again.
  Actual is 123 (122 pass, 1 skips without `mcp` installed).

### Verification

The portable command installs clean, and the server it produces enumerates all 11
tools, on real Python 3.11, 3.12 and 3.13 (previously only 3.11 was ever exercised).
The hash-pinned CI file is unchanged apart from its header comment and still installs
identically under `--require-hashes`. 123 tests collected, 122 pass + 1 skip; spec
lint clean; no regressions.

## [1.1.2] - 2026-08-28

Fixes from a visitor-path audit: a fresh clone, in a clean container, with no prior
knowledge, walking the CLI, the skill and the MCP server exactly as documented. The
engine itself was sound; everything found was packaging or documentation that breaks
the experience described in `ai/INSTALL.md`. No spec, gate, schema or lifecycle changes:
every 1.1.1 cycle document remains valid.

### Fixed

- **The documented MCP server install cannot start (critical).** `pip install mcp
  pyyaml` resolves to mcp 2.x today, which renamed `FastMCP` to `MCPServer`; `server.py`
  imports the old name and the process dies before serving anything. The MCP server had
  no CI coverage at all, which is why this went unseen. Added `ai/mcp/requirements.txt`,
  hash-pinned like `ai/requirements-ci.txt`, pinning `mcp` below 2.0, and a CI step that
  installs it and asserts the server enumerates its 11 tools.
- **The skill's own commands assume a working directory it will never have (high).**
  Every command in `SKILL.md`, packaged and in-place alike, was a bare relative path to
  `daver_cli.py`. An installed skill runs with the agent's working directory set to
  whatever project it is securing, not this repository, so every command failed. `SKILL.md`
  now opens the Workflow section by having the agent resolve the real path first.
- **The packaged `.skill` names an install mechanism that does not exist (high).**
  `ai/INSTALL.md` said "Install `dist/dave-r.skill` in Claude Code or Cowork"; neither
  product installs a zip that way, and Cowork does not read the directory the fix below
  writes to. Corrected to the actual unpack step for Claude Code, and scoped the claim:
  Cowork is not supported until this ships as a plugin.
- **`DAVER_WORKSPACE` failed open (medium).** Unset, the MCP server silently adopted the
  process's working directory as the boundary confining cycle paths, resolver reads and
  the trust anchor, contradicting this repo's own fail-closed posture. The server now
  refuses to start without an explicit `DAVER_WORKSPACE`.
- **Stale path in `ai/mcp/README.md` (low).** Its example config pointed at
  `dave-r-ai/mcp/server.py`, a directory that does not exist; `ai/INSTALL.md`'s copy was
  already correct. Also fixed a second, previously unnoticed stale relative path in the
  same file's CI example. Both now match.
- **Version and count drift (low).** `README.md` said v1.1.0 while the spec and
  `CHANGELOG.md` had already moved to 1.1.1; `ai/INSTALL.md` and `ai/README.md` both
  still said 84 tests against an actual 122. No git tags existed at all, so nothing could
  be pinned or checked out; this release is the first tagged one.

### Verification

Fresh-clone conditions, empirically: real `pip install --require-hashes` against the new
`ai/mcp/requirements.txt` on a clean venv; the real MCP server started, refused to start
without `DAVER_WORKSPACE`, and enumerated its 11 tools; the packaged skill, unpacked and
invoked from an unrelated project directory with the resolved path, ran correctly, and
the original bare-relative form was reconfirmed broken from the same directory first. 122
tests pass (123 including the new MCP-gated test, which skips without `mcp` installed);
spec lint clean.

## [1.1.1] - 2026-08-28

Security fixes from an adversarial review of v1.1.0. No lifecycle or artifact changes:
every v1.1.0 cycle document remains valid.

The review's central observation is the one that reorders everything else. v1.1.0's threat
model was written for one deployment (your agent, your gates, your workspace) and then
shipped as an open-source tool that strangers install and point at code they have not
vetted. That moves the victim, and it makes the **defaults** the security policy: you
cannot instruct every downstream user, and almost none will read the threat model.

### Fixed

- **Remote code execution in the default install (critical).** Running the gates on an
  untrusted document executed commands from that document's directory. `.daver/resolvers.json`
  was read from the working directory, so it travelled inside the repository under
  examination, and the "argv list, not a shell string" defence did not hold, because an
  argv list whose first element is a shell is a shell. `exec` resolvers are now **not
  registered by default** (`DAVER_ENABLE_EXEC=1` or `--allow-exec-resolvers` to opt in),
  `argv[0]` is allowlisted against interpreters, and inline-code flags are refused.
- **The documented MCP boundary did not bound the layer doing the work (critical).**
  `DAVER_WORKSPACE` confined cycle paths while the resolver layer read `DAVER_EVIDENCE_ROOT`,
  defaulting to the process working directory, so pinning the documented boundary bought
  nothing. There is now one boundary, supplied by the caller, applied to cycle paths,
  resolver reads and the trust anchor alike. The MCP server refuses to start with exec
  resolvers enabled.
- **An agent could forge a human sign-off (critical).** X-2 rests on the agent having no
  private key, but the trust anchor resolved inside the workspace the agent operates in,
  and `.gitignore` excluded it so no committed copy existed to compare against. The anchor
  now resolves from operator space and one inside the audited workspace is refused.
- **Evidence laundering at two hops (high).** `derived_from` was checked one hop deep, so
  `asserted → derived → derived` reached an enforcement gate as valid evidence. The
  derivation graph is now walked to its roots with a visited set; unresolvable and
  parentless derivations fail too.
- **X-3 reported a clean pass having verified nothing (high).** `check:` gates could not
  express "not applicable", so the evidence gate went green for every consumer with no
  telemetry resolvers registered, which is everyone on first run. Checks can now report
  applicability, and `agent-operated` promotes X-3 to blocking. It distinguishes a source
  a resolver ran and could not find (a fabrication signal, always blocking) from a
  telemetry system with no registered resolver (an operator gap, reported as not
  applicable). Only `regulated` treats the second as a failure, so adopting
  `agent-operated` does not require standing up a telemetry backend first.
- **A misspelled reference root became a passing gate (high).** An unrecognised root was
  returned as a string literal, so `exists` and `ne` both passed. `lint()` now dry-runs
  every gate's references and fails the build, which also gives third-party adapter
  authors a conformance check they did not have.
- **The signature covered less than claimed (medium).** The signed subject took only
  `len(bypasses)` and a list of exception ids, so a signed cycle could be rewritten while
  the signature stayed valid: bypass dispositions flipped, exception scope and expiry
  changed, control enforcement modes altered, the audit log deleted. It now signs digests
  of whole sub-documents plus the audit chain head, and carries a `subject_version` so old
  signatures fail loudly. Signing the chain head also closes, for signed cycles, the
  tamper-and-re-chain risk the threat model documented as residual.
- **Symlinks walked out of the containment root (medium).** Both checks used `abspath`,
  which normalises `..` but follows symlinks. Now `realpath`, with symlinks refused.
- **CI failed on every push to main (medium).** The gate loop skipped the scenario fixtures
  but not the fixtures directory, so it gated `reference.cycle.yaml` under `agent-operated`,
  which it can never satisfy. A permanently red required check teaches people to merge past
  red. The loop now skips the whole fixtures directory, and a separate step asserts the
  fixture still behaves as documented.
- **Unpinned CI dependencies (medium).** Actions are pinned to commit SHAs and Python
  dependencies to hashes in `ai/requirements-ci.txt`, since the job's output *is* the
  security control.
- **Unbounded regex over agent-written strings (medium).** `matches` truncates its subject.

### Changed

- The CI template ships with `DAVER_ENABLE_EXEC: '0'` set explicitly rather than merely
  absent, and a header explaining that the `pull_request` trigger is load-bearing, that
  `pull_request_target` and secrets are unsafe here, and why.
- `THREAT-MODEL.md` gains T-13 (consumers copy the CI template) and corrects four claims
  that were false under the distribution model, in place rather than by deletion.
- `ai/mcp/README.md` no longer claims a posture the code did not have.
- 33 regression tests added, one per finding, each written to fail on v1.1.0.

---

## [1.1.0] - 2026-08-28

The framework was written for humans and worked. Expressing it in a form an agent could
execute exposed nine places where a requirement was implicit, and an implicit requirement
is one a machine cannot check and a tired human skips at 2am. This release makes them
explicit. It also adds the machine-executable layer itself.

MINOR, not MAJOR: the five stages are unchanged, and Triage is a gate at the front of
Define rather than a sixth stage. Cycles run under v1.0.0 remain valid; they will simply
be missing artifacts that v1.1.0 requires.

### Added

- **Triage gate (stage 0).** Planned, expedited and emergency tracks, each with its own
  shadow window, approval level and backfill obligation. v1.0.0 had no path for an attack
  already causing damage: both published scenarios opened mid-incident and then ran 5 and
  7 day shadow windows, which in the credential-stuffing case meant absorbing a week of
  account takeovers by default rather than by decision.
- **Alternatives considered, in Define.** At least one option on a different enforcement
  plane, including any root-cause fix, with the reason it was rejected. Without this the
  framework quietly pushed every problem toward the edge, which undercut the vendor-neutral
  claim.
- **Measured baselines, in Define.** Every success metric carries a value measured before
  anything ships. Without a baseline you cannot separate a control's false positives from
  pre-existing failures, and every post-rollout number becomes unfalsifiable.
- **Observable signature, per threat scenario.** If you cannot say how a threat appears in
  telemetry, you cannot validate the control that addresses it.
- **Rollback granularity and degraded posture, in Architect.** Rollback restores
  availability and simultaneously restores the abuse. Every control now states what
  defends the asset during the rollback window.
- **Evasion analysis, in Validate.** Three named bypasses, one tested, each with a
  disposition. Both published scenarios were bitten in Refine by evasion that was
  predictable at design time: scrapers dropping to 290 under a 300 req/min limit, attackers
  spoofing app tokens with emulators.
- **Exception governance.** Compensating control, blast radius, and a defined expiry action
  (`auto-revoke`, `escalate`, `block-change`, `review-required`; deliberately no
  `auto-extend`). Undefined expiry behaviour is how every register drifts into permanent
  exceptions.
- **Bypass mechanism strength ordering, in Module A.** Cryptographic identity, mTLS, signed
  header, API key, IP, ASN. The last two require written justification and a shortened
  expiry: IP allowlists are spoofable wherever the origin trusts a client-supplied address,
  and an ASN can contain thousands of unrelated hosts.
- **Statistical obligations, in Module C.** State the prior, group correlated signals,
  define and measure calibration, derive thresholds from the observed distribution, provide
  an adverse action path, keep an unGated holdout. This was the most differentiated section
  of the framework and the thinnest.
- **Escalate rather than ratchet, in Refine.** Three adjustments to the same threshold
  signals a losing control class. Change the class, not the number.
- **Complexity trend, in Refine.** Control count, exception count, mean exception age. The
  framework claimed the system gets simpler over time; counting is what makes that
  falsifiable.
- **Abort criteria per rollout stage, in Execute.** A stage with no abort criterion is not
  staged, it is just slow.
- **The `ai/` layer.** Vendor-neutral spec (JSON schemas, 44 core gates, 4 adapters,
  19 adapter gates, an agent contract), a reference gate engine and CLI, an MCP server,
  an agent skill, conformance evals, and a threat model.
- **Committed diagram assets** under `assets/`, replacing external attachment URLs that a
  fork or clone could not carry.

### Changed

- Scenario files renamed from `scenario1.md` / `scenario2.md` to descriptive names and
  moved under `scenarios/`, with an index.
- Both scenarios gained a "what it cost" section and an honest account of what v1.0.0
  missed in each. They previously read as unqualified wins, which experienced practitioners
  correctly discount.
- README rewritten. It had claimed the core document was a PDF and that templates and
  worked examples were "planned for a future release", months after both shipped.
- Templates updated to match the stages, including the new required fields.

### Fixed

- **Placeholder values could satisfy gates.** A fresh `daver scaffold` emitted
  `raci.accountable.identity: "TODO"`, which passed D-5: it exists and does not match the
  team/group pattern. A cycle claiming a named accountable owner when there is none is the
  worst false pass the system can produce, since every signature gate compares against that
  identity. New gate D-0 rejects placeholder text anywhere it can reach a gate. Found by
  running a live agent against the eval workspace.
- **Gates that held vacuously were reported as passes.** A gate iterating an empty
  collection returned a pass, so an empty exception register read as "exceptions are
  governed". The engine now separates **passed** from **not applicable**, and the report
  lists the latter with the words "not evidence of safety". Also found by the live run.
- **Licensing contradiction.** The framework recommended reserving commercial repackaging
  for written permission, while the applied licence (CC BY 4.0) already grants it
  irrevocably. The recommendation was removed rather than left to create an expectation the
  licence does not support. The enforceable part, that attribution does not imply
  endorsement, is retained and stated plainly.
- Version drift. Templates and scenarios shipped in February 2026 without a version bump,
  in a framework whose own Versioning section requires changes to be intentional and
  documented. This changelog exists so that does not recur.

---

## [1.0.0] - 2025-12-14

Initial public reference.

### Added

- The five-stage lifecycle: Define, Architect, Validate, Execute, Refine, each with intent,
  key activities, core outputs and exit criteria.
- Core principles.
- Module A (Edge and WAF Expansion), Module B (Cloud Posture and Connectivity),
  Module C (Bot and Fraud Defense, Bayesian Extension), Module D (Governance and Delivery).
- Metrics that define success, across security effectiveness, business safety and
  operational quality.
- Five starter templates.
- CC BY 4.0 licence.

[1.1.1]: https://github.com/DtheRock/DAVE-R/releases/tag/v1.1.1
[1.1.0]: https://github.com/DtheRock/DAVE-R/releases/tag/v1.1.0
[1.0.0]: https://github.com/DtheRock/DAVE-R/releases/tag/v1.0.0
