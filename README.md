# MCP Security Gateway

[![CI](https://github.com/Chippppy/mcp-security-gateway/actions/workflows/ci.yml/badge.svg)](https://github.com/Chippppy/mcp-security-gateway/actions/workflows/ci.yml)

A proxy between an AI agent and its [MCP](https://modelcontextprotocol.io) servers. It
decides which tools the agent can see and call, checks every argument, blocks tool
definitions that change or look poisoned, and logs what happened.

```
agent  <-->  mcp-gateway  <-->  MCP server
              policy, pins, scanner, approvals, audit log
```

## What it does

AI assistants can use tools to read files, send messages and look things up. Other people often write those tools. A tool might ask for more access than it needs, change after you've approved it, or hide instructions for the assistant that you never see.

This gateway sits between the assistant and its tools. You write down what's allowed. It checks every tool call against that list, checks what the tools send back, and says why when it refuses something. It can't catch everything: see [Limitations](#limitations).

<picture>
  <source media="(max-width: 600px)" srcset="docs/assets/gateway-explainer-phone.svg">
  <img alt="The gateway sits between an AI assistant and its tools, runs four checks, then allows or blocks the request and logs it" src="docs/assets/gateway-explainer.svg">
</picture>

## Demo

![The demo: an ordinary request is allowed and seven attacks are blocked, the audit log lists each refusal, and 44 defences are switched off one at a time](docs/assets/mcp-gateway-demo.gif)

*Made from the output of `npm run demo` and `npm run check:defences`. The second command takes several
minutes, so it is sped up here.*

## Quick start

Requires Git and Node.js 22 or later.

```bash
git clone https://github.com/Chippppy/mcp-security-gateway
cd mcp-security-gateway
npm ci
npm run demo
```

The demo connects a real MCP client through the gateway to a deliberately malicious server
(its payloads are inert) and checks seven attacks: tool poisoning, changed definitions,
excess tools, path traversal, credential exfiltration, name shadowing and call flooding.

## Using it with your own server

Write a policy ([reference](docs/policy-reference.md)):

```yaml
version: 1
servers:
  files:
    tools: { allow: [read_text_file, list_directory] }
    rules:
      read_text_file:
        args:
          path: { type: path, within: [/home/me/project], deny: ['\.env'] }
      list_directory:
        args:
          path: { type: path, within: [/home/me/project] }
```

Then put the gateway in front of the server in your MCP client's configuration, using
absolute paths. The filesystem server below is only an example. The gateway has not been tested with it (see
[Limitations](#limitations)):

```json
{
  "mcpServers": {
    "files": {
      "command": "node",
      "args": [
        "/path/to/mcp-security-gateway/dist/main.js", "run",
        "--policy", "/path/to/policy.yaml", "--server", "files", "--",
        "npx", "-y", "@modelcontextprotocol/server-filesystem", "/home/me/project"
      ]
    }
  }
}
```

Streamable HTTP works on either side: `--url` for a remote server, and
`--listen 127.0.0.1:3000` to accept clients. Run `node dist/main.js --help` for all options.

See what was refused with `node dist/main.js audit --decision deny`.

## Results

### Latency

Median across 5 rounds of 2,000 sequential `read_file` calls over stdio, including policy
checks, output scanning and an audit write. Measured with Node v26.0.0 on an AMD Ryzen 9 7950X 16-Core Processor with a trivial
server, so it shows the gateway's own cost.

| | Direct | Through gateway | Added |
|---|---|---|---|
| p50 | 0.03 ms | 0.25 ms | 0.22 ms |
| p95 | 0.08 ms | 0.39 ms | 0.30 ms |
| p99 | 0.14 ms | 0.65 ms | 0.50 ms |

`npm run bench:latency`, data in [latency.json](docs/results/latency.json).

### Scanner

| Hand-written samples | Flagged |
|---|---|
| Malicious | 21 of 32 (66%) |
| Benign, weighted towards hard cases | 6 of 40 (15%) |

It caught **none** of the 5 paraphrased, 3 non-English or 2 spaced and look-alike-letter
attacks. The rules and samples share one author (an AI coding agent), so real-world
detection is likely lower.
Don't rely on the scanner. The allowlist, argument rules and pinning give the real protection.

`npm run eval:scanner`, [full results](docs/results/scanner.md).

## Limitations

> [!WARNING]
> The gateway is not a sandbox. It only controls the messages that pass through it.

- A malicious stdio server runs as your user. The gateway only controls what passes
  through MCP; sandbox untrusted servers separately.
- Paraphrased or translated injections get past the scanner.
- Pinning trusts the first definition it sees unless `pinning: manual` is set.
- Credential detection covers known formats only.
- Resource and prompt content is scanned but has no per-item rules. MCP tasks are refused.
- Over HTTP, a server-initiated message is dropped if the client has no open event stream.
- No testing yet against third-party MCP servers or desktop clients.

The full list is in the [threat model](docs/threat-model.md).

## Development

```bash
npm run lint
npm test
npm run check:defences   # disables each defence in turn and requires a test to fail
```

---

[Write-up](https://harrychipman.com/posts/McpSecurityGateway-Post.html) · [Architecture](docs/architecture.md) ·
[Policy reference](docs/policy-reference.md) · [Threat model](docs/threat-model.md) · MIT licence
