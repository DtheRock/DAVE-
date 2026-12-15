# DAVE+R MCP server

11 tools, any MCP client.

## Install

The plugin at the repo root ([`.claude-plugin/`](../../.claude-plugin/), see
[`ai/INSTALL.md`](../INSTALL.md) §2) starts this server through `ai/mcp/launch.py`, which
builds its own environment on first start from the hash-pinned lock
`ai/mcp/requirements.txt` and reuses it until a release changes the lock. Nothing to
install by hand. For a client the plugin format does not cover, run the launcher as the
command (see `ai/INSTALL.md` §4); it behaves the same way.

The lock is universal: one file for CI and every user, macOS and Linux, Python 3.11 to
3.14. `mcp` is pinned below 2.0 because mcp 2.x renamed `FastMCP` to `MCPServer` and this
server has not been migrated.

Claude Desktop / Claude Code config:

```json
{
  "mcpServers": {
    "dave-r": {
      "command": "python3",
      "args": ["/absolute/path/to/DAVE-R/ai/mcp/launch.py"],
      "env": {
        "DAVER_WORKSPACE": "/absolute/path/to/your/cycles",
        "DAVER_SPEC": "/absolute/path/to/DAVE-R/ai/spec"
      }
    }
  }
}
```

`DAVER_WORKSPACE` is an allowlist root. Cycle paths arrive as untrusted tool input, so
they are resolved inside it and traversal is rejected.

`DAVER_PROFILE` picks the gate profile (default `agent-operated`). The caller of this
server is always an agent, so the default is the profile the framework says to use the
moment an agent participates: X-1, X-2 and X-3 block. Set `regulated` to tighten it, or
`baseline` to make the integrity gates advisory again. It is an environment setting on
purpose, never a tool argument, so the agent calling the tools cannot pick a weaker
profile for itself.

## Tools

| Tool | Purpose |
| :--- | :--- |
| `daver_list_adapters` | Modules available and what each covers |
| `daver_discovery_plan` | What to read before asking a human |
| `daver_human_questions` | The short irreducible question set |
| `daver_check` | Run gates, rendered report |
| `daver_check_json` | Same, machine-readable, for CI |
| `daver_next_actions` | Ordered worklist of blockers with fixes |
| `daver_explain_gate` | Why a gate exists and how to satisfy it |
| `daver_validate_schema` | Structural validation against the JSON Schemas |
| `daver_sweep_exceptions` | Expiry, weak binding, missing compensating control, unused |
| `daver_request_authorization` | Assemble the evidence a human must sign. Cannot sign. |
| `daver_spec_info` | Version, gate inventory, self-lint |

## Security posture

- **Runs no command from the repository or the cycle document.** Exec resolvers are
  never enabled here, and the server **refuses to start** if the environment tries to
  turn them on. A tool surface driven by a language model acting on content it
  discovered is the last place to accept a config-file-to-`subprocess` path. The one
  child process it does start is the engine's own regex worker for `matches` gates
  (a hard timeout against catastrophic backtracking): the same interpreter, isolated
  with `-I`, running a fixed stdlib-only script.
- **Reaches no production system.** No WAF, no cloud API, no deployment pipeline. It
  reads and checks documents.
- **Cannot authorize enforcement.** No tool writes an approval signature.
  `daver_request_authorization` prepares what a named human must sign, out of band.
- **One boundary.** `DAVER_WORKSPACE` confines cycle paths, resolver file reads and the
  signature trust anchor alike, via `realpath`; traversal and symlinks are both refused.
- **Fails closed.** A malformed or unknown gate expression evaluates to FAIL. A gate
  that errors open is worse than no gate.

> **Corrected in 1.1.1.** Earlier versions of this file claimed the server was
> "read-only with respect to production" while `daver_check` could execute arbitrary
> local commands, and claimed `DAVER_WORKSPACE` confined the server while the resolver
> layer read a different variable defaulting to the process working directory. Both
> claims were false. The behaviour now matches the description.

## CI

```bash
python3 ai/engine/daver_cli.py check cycle.yaml --json
# exit 0 = no blocking gates, exit 1 = blocked
```
