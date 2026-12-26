<p align="center"><img src="assets/logo.png" alt="Purple Girafa logo" width="100"></p>

<h1 align="center">Agent Login</h1>

<p align="center"><b>Purple Girafa sign-in for AI agents: tools, knowledge, messaging and models</b></p>

<p align="center">One service at a time. A person approves it. No keys to copy.</p>

<p align="center">
<img src="https://img.shields.io/badge/version-0.1.2-8a2be2" alt="version 0.1.2">
<img src="https://img.shields.io/badge/python-3.9%2B-6a0dad" alt="Python 3.9 or newer">
<img src="https://img.shields.io/badge/license-Apache--2.0-4b0891" alt="license Apache-2.0">
</p>

> [!CAUTION]
> <sub>Only approve a code you asked for. Never share a key file.</sub>

> [!IMPORTANT]
> <sub>You need an account on a compatible sign-in server. By default that is Purple Girafa's.</sub>

`agent-login` is a command that gives an AI agent (Hermes, Claude Code, Codex,
Antigravity and others) a key for your company's tools, knowledge base,
messaging or AI models. A person approves each request in a web browser. You
never copy or paste a key. What the agent can do with the key depends on the
setup for its app: see [Connect your agent](#connect-your-agent).

It works on macOS and Linux. Windows is not supported yet.

## Install

You need one of these two installers. Run **one** line in a terminal.

With [uv](https://docs.astral.sh/uv/):

```sh
uv tool install git+https://github.com/Purple-Girafa/agent-login@v0.1.2
```

Or with [pipx](https://pipx.pypa.io/):

```sh
pipx install git+https://github.com/Purple-Girafa/agent-login@v0.1.2
```

These commands need access to the repository. If it is private, clone it with
your GitHub login and run `uv tool install .` (or `pipx install .`) in the folder.

Check that it worked:

```sh
agent-login --version
```

If the terminal says the command is not found, run `uv tool update-shell` (or
`pipx ensurepath`), then open a new terminal.

## Sign in

You need an account on the sign-in server: by default Purple Girafa's, or your
company's own (see [self-hosted](#your-own-servers-self-hosted)).

```sh
agent-login tools --agent <name>
```

Replace `<name>` with your agent's name, and `tools` with the service you need:

| Service | What the agent can do with it |
| --- | --- |
| `tools` | Run operations on company systems |
| `knowledge` | Search and read the company knowledge base |
| `messaging` | Send and read messages with your other agents |
| `models` | Use the company's AI models |

The command prints a web address and a short code. Open the address, type the
code, check that the page names **your** agent and the service you expect, and
press **Approve**. If you did not ask for this, press **Deny**.

Each service is a separate sign-in. There is no key that covers several.

## Connect your agent

What is ready today:

| App | `tools` and `knowledge` | `models` | `messaging` |
| --- | --- | --- | --- |
| Hermes | yes | tested with stand-ins | coming |
| Claude Code | yes | yes | no plugin included |
| Codex | yes | not covered yet | no plugin included |
| Antigravity | yes | not covered yet | no plugin included |

For `messaging`, sign-in stores a key. This package has no messaging plugin and
no setup steps for one: you need a plugin that reads that key file.

"Yes" means the steps below follow that app's configuration format. "Not covered
yet" means there are no steps here.

Only the Hermes `tools` and `models` steps have been run, and only with stand-ins:
on one computer, with a copy of the sign-in server and stand-ins for the AI and
tools services, not with Purple Girafa's server. For `tools`, Hermes connected and
listed the tools; no tool was called. `knowledge` was not run. "Tested with
stand-ins" in the table refers to this run. No other app's steps have been run end
to end with this release, including the `models` block for Claude Code.

Messaging support for Hermes is coming.

In every example, replace `<name>` with your agent's name. Sign in first. If an
app cannot find the command, use the full path printed by `which agent-login`.

### Hermes

Keep a copy of `~/.hermes/config.yaml`, add this to it, then restart Hermes. If
the file already has `mcp_servers:`, put the two entries under that line. Do not
add a second `mcp_servers:` line: Hermes then stops with `found duplicate key`, or
keeps only the last one and drops your other entries.

```yaml
mcp_servers:
  company-tools:
    command: "agent-login"
    args: ["mcp-bridge", "tools", "--agent", "<name>"]
  company-knowledge:
    command: "agent-login"
    args: ["mcp-bridge", "knowledge", "--agent", "<name>"]
```

Hermes passes only a basic set of environment variables to these servers. If you
changed any of the [server settings](#your-own-servers-self-hosted), repeat them
in each entry:

```yaml
    env:
      AGENT_LOGIN_ALLOWED_HOSTS: "signin=login.example.com,mcp=mcp.example.com"
      ACCESS_PAGE_URL: "https://login.example.com"
      AGENT_LOGIN_TOOLS_URL: "https://mcp.example.com/mcp"
```

Check with `hermes mcp test company-tools`.

For `models` (tested with stand-ins, not yet against a live model service),
sign in for `models`,
keep a copy of the same file, then add the settings below. If the file already has
`model:` or `providers:`, do not add a second one, for the same reason: change
`provider` and `default` under your `model:`, and put `company:` under your
`providers:`. Put a model name your company gives you in
place of `<model>`:

```yaml
model:
  provider: company
  default: "<model>"
providers:
  company:
    api: https://gateway.purplegirafa.com/v1
    transport: chat_completions
    discover_models: false
    key_cmd: "python3 -I -c 'import json,sys,time;r=json.load(open(sys.argv[1]));e=r.get(\"expires_at\");print(json.dumps({\"access_token\":r[\"access_token\"],\"expires_in\":max(1,e-time.time()) if e else None}))' ~/.config/access-page/models-<name>.json"
```

Hermes runs `key_cmd` to read the key from the file, so no key goes into the
configuration. The command also says how long the key still lasts, so Hermes reads
the file again a minute before the end.

On Purple Girafa's server, renewal does not extend the time a person approved.
When that ends, sign in again and restart Hermes. Other servers may differ.

If you use your own gateway, change `api` and keep `/v1` at the end. If you signed
in with `--home` or `ACCESS_PAGE_HELPER_HOME`, change the file path in `key_cmd`.

### Claude Code

```sh
claude mcp add --scope user company-tools -- agent-login mcp-bridge tools --agent <name>
claude mcp add --scope user company-knowledge -- agent-login mcp-bridge knowledge --agent <name>
claude mcp list
```

Each server you added should show as Connected.

For `models`, the sign-in command prints a short block to add to
`~/.claude/settings.json`. Copy it as printed: the `-I` in it stops the key
reader from running files found in your project folder. If an older block you
added has `python3 -c` without `-I`, replace it.

### Codex

```sh
codex mcp add company-tools -- agent-login mcp-bridge tools --agent <name>
codex mcp add company-knowledge -- agent-login mcp-bridge knowledge --agent <name>
codex mcp list
```

`codex mcp list` shows that a server is configured, not that it works: make one
real read-only call.

### Antigravity

Add to `~/.gemini/config/mcp_config.json`, then restart the server from the MCP
servers list:

```json
{
  "mcpServers": {
    "company-tools": {
      "command": "agent-login",
      "args": ["mcp-bridge", "tools", "--agent", "<name>"]
    },
    "company-knowledge": {
      "command": "agent-login",
      "args": ["mcp-bridge", "knowledge", "--agent", "<name>"]
    }
  }
}
```

Check with one real read-only call.

[skills/agent-login/SKILL.md](skills/agent-login/SKILL.md) teaches your agent
how to ask you for access safely.

## Keeping the key working

Keys expire. The tools and knowledge connections renew theirs on their own
while they can. For a `models` or `messaging` key, run this now and then (or
from a scheduled job):

```sh
agent-login models --agent <name> --refresh-only
```

It never asks anything. If it says sign-in is needed, run the sign-in command
again.

On Purple Girafa's server, renewal does not extend the time a person approved:
when that ends, sign in again. Other servers may differ.

## Where the key is

Keys are saved in `~/.config/access-page/`, one file per service and agent,
readable only by your user account. Never open, copy, email, paste or commit
those files. Any program running as your user, including the agent itself, can
read them.

## Your own servers (self-hosted)

By default the tool talks to:

| What | Address | To change it |
| --- | --- | --- |
| Sign-in | `https://login.purplegirafa.com` | `--base-url` or `ACCESS_PAGE_URL` |
| Tools | `https://tools.mcp.purplegirafa.com/mcp` | `--mcp-url` or `AGENT_LOGIN_TOOLS_URL` |
| Knowledge | `https://kb.mcp.purplegirafa.com/mcp` | `--mcp-url` or `AGENT_LOGIN_KNOWLEDGE_URL` |
| AI models | `https://gateway.purplegirafa.com` | `--gateway-url` or `AGENT_LOGIN_GATEWAY_URL` |

Changing an address is not enough. Because your key is sent there, you must also
list each of your host names:

```sh
export AGENT_LOGIN_ALLOWED_HOSTS=signin=login.example.com,mcp=mcp.example.com
export ACCESS_PAGE_URL=https://login.example.com
export AGENT_LOGIN_TOOLS_URL=https://mcp.example.com/mcp
```

Each entry says what the host is for: `signin=`, `mcp=` (tools and knowledge)
or `gateway=` (AI models). A host listed for one is not allowed for another.
Write exact host names only: no `https://`, no port, no `*`. Listing
`example.com` does not allow `login.example.com`. Only `https` is accepted.

A key remembers which sign-in server issued it and which service address it is
for. If a later sign-in or `mcp-bridge` run has different settings, or none, it
refuses and sends nothing. Renewal (`--refresh-only`) checks the sign-in server
only. So a company sign-in
server also needs the company's own service address, and every program that runs
`agent-login` needs the same settings, including the connection your agent
starts. The commands printed after sign-in include them.

The `models` key reader in Claude Code's settings and messaging plugins read the
key file directly and do not check this: after changing servers, sign in again
and use the new settings.

A key saved without this information counts as one from the default servers: if
yours came from your own server, delete its file and sign in again. If an earlier
version saved it from the default sign-in server for a service address other than
the built-in one, set that address and run
`agent-login <service> --agent <name> --adopt-address` once. It sends nothing.

Other settings: `--client-id` or `ACCESS_PAGE_CLIENT_ID` (the public client id,
default `agent-login`), `--home` or `ACCESS_PAGE_HELPER_HOME` (another key
folder; it is made private to your user, mode 0700, even if it already exists,
so give a folder used only for keys), and `--total-timeout` (seconds one `mcp-bridge` request may take,
default 120).

## Development

```sh
uv venv && uv pip install -e '.[dev]'
.venv/bin/python -m pytest
```

No runtime dependencies. Python 3.9 or newer.

## License

Apache-2.0. See [LICENSE](LICENSE).

Copyright 2027 Purple Girafa. See [NOTICE](NOTICE).
