# Changelog

## 0.1.3

- Skill (`skills/agent-login/SKILL.md`): clarify what each service provides (including
  POC/project tasks under `tools`), instruct agents to ask their human for the
  registered agent name instead of guessing an app name, and add troubleshooting rows
  for sign-in page and common setup errors (`No agent can use ... yet`, approved-name
  mismatches, `command not found`, bridge agent-name mismatches, and per-tool policy
  refusals).

## 0.1.2

- The printed `claude mcp add` command names the server `company-tools` or
  `company-knowledge`, as the documentation does.
- Documentation: which apps have setup steps today (Hermes first), that no
  messaging plugin is included, and that only `agent-login` itself checks which
  server a key belongs to.
- New README header with the logo.
- README: setup for AI models in Hermes. The Hermes steps for `tools` (connect and list
  the tools) and `models` were run on one computer with a copy of the sign-in server and
  stand-ins for the AI and tools services, not against a live service. `knowledge` was
  not run.
- `mcp-bridge`: an input line nested too deeply no longer stops it, and a server
  reply that is not readable text gets the same clear error as other non-JSON.
- Property-based tests for where a key may be sent, what a broken server can do
  and what reaches the terminal.
- Copyright notice (`NOTICE`).
- Broken input no longer stops the tool: a `mcp-bridge` line that is not UTF-8, a
  request id of the wrong type, deeply nested or impossible values in a reply.
- Text from the sign-in server is shown without control characters, keys or codes.

## 0.1.1

- `--adopt-address`: record the service address on a key saved by an earlier
  version, so it works with a listed address without a new approval. Default
  sign-in server only; sends nothing.

## 0.1.0

- `agent-login <service> --agent <name>`: browser-approved sign-in for one of
  `models`, `tools`, `knowledge` or `messaging`; the key is stored in a 0600
  file and never printed.
- `--refresh-only` for unattended renewal.
- `agent-login mcp-bridge <tools|knowledge>`: a stdio MCP server in front of the
  tools and knowledge services.
- Self-hosted deployments: endpoint overrides, plus an exact-name host
  allow-list per role (`AGENT_LOGIN_ALLOWED_HOSTS`, entries `signin=`, `mcp=`
  and `gateway=`).
- Each key is bound to the sign-in server and service address it was made for;
  any mismatch is refused before anything is sent.
- The printed `apiKeyHelper` runs Python in isolated mode (`-I`).
