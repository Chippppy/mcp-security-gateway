# MCP Security Gateway

`a security checkpoint for AI tool use`

A proxy between an AI agent and its [MCP](https://modelcontextprotocol.io) servers. It
decides which tools the agent can see and call, checks every argument, blocks tool
definitions that change or look poisoned, and logs what happened.

```
agent  <-->  mcp-gateway  <-->  MCP server
              policy, pins, scanner, approvals, audit log
```

## The idea, without the jargon

AI assistants can now *do* things: read files, send messages, look things up. They do it through add-on **tools**, often written by someone else. A tool can quietly ask for more than it should, change what it does after you agreed to it, or slip instructions to the assistant that you never see.

This gateway is the security desk in between. You write down what is allowed. Every tool call is checked against that list before it reaches a tool, replies are screened on the way back, and refusals come with a reason. Like any checkpoint, it has limits, listed under
[where it stops](#where-it-stops).

![A checkpoint between an AI assistant and its tools: four checks, then the request is allowed or refused, and logged](docs/assets/gateway-explainer.svg)

## Watch it refuse things

![The demo: an ordinary request is allowed and seven attacks are blocked, the audit log lists each refusal, and 44 defences are switched off one at a time](docs/assets/mcp-gateway-demo.gif)

*Recorded from `npm run demo` and `npm run check:defences`; the lists and tables are drawn from what they
printed. The defence check takes several minutes and is replayed quickly.*

## Try it

Requires Node.js 22 or later.

```bash
npm ci
npm run demo
```

The demo connects a real MCP client through the gateway to a deliberately malicious server
(its payloads are inert) and checks seven attacks: tool poisoning, changed definitions,
excess tools, path traversal, credential exfiltration, name shadowing and call flooding.

## Put it in front of your own server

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
absolute paths. The filesystem server here only illustrates the shape; the gateway has not
been tested against it (see [where it stops](#where-it-stops)):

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

## What was measured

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
Treat the scanner as a tripwire; the allowlist, argument rules and pinning are what hold.
`npm run eval:scanner`, [full results](docs/results/scanner.md).

## Where it stops

> [!WARNING]
> A checkpoint is not a sandbox. Know what it does not cover.

- A malicious stdio server runs as your user. The gateway only controls what passes
  through MCP; sandbox untrusted servers separately.
- Paraphrased or translated injections get past the scanner.
- Pinning trusts the first definition it sees unless `pinning: manual` is set.
- Credential detection covers known formats only.
- Resource and prompt content is scanned but has no per-item rules. MCP tasks are refused.
- Over HTTP, a server-initiated message is dropped if the client has no open event stream.
- No testing yet against third-party MCP servers or desktop clients.

The full list is in the [threat model](docs/threat-model.md).

## Working on it

```bash
npm run lint
npm test
npm run check:defences   # disables each defence in turn and requires a test to fail
```

---

[Write-up](docs/blog/McpSecurityGateway-Post.html) · [Architecture](docs/architecture.md) ·
[Policy reference](docs/policy-reference.md) · [Threat model](docs/threat-model.md) · MIT licence
