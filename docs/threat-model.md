# Threat model

## Setting

The gateway sits between an MCP client (an agent) and one MCP server. A second server gets
a second gateway; gateways that share a state directory can detect name clashes.

**Trusted:** the person who writes the policy, the host the gateway runs on, and the
gateway's dependencies.

**Not trusted:** the MCP server (its tool definitions, outputs, errors, notifications and
requests), and the arguments the agent sends, since the model producing them may already
have been manipulated.

**Protected:** files and credentials reachable through tools, the user's control over what
the agent does, and an accurate record of it.

## Threats

Each has tests in `tests/security/`, and `npm run check:defences` confirms they fail when
the defence is removed.

| Threat | Defence | What remains |
|---|---|---|
| Tool poisoning: instructions hidden in descriptions, schemas or server instructions | Heuristic scanner; flagged tools cannot be called | Paraphrases and other languages pass. See [results](results/scanner.md) |
| Definition drift: a tool changes after approval | The whole definition is hashed and stored; changes are blocked until approved | A server can change behaviour without changing its definition. First-use pinning trusts the first version |
| Over-broad permissions | Required allowlist; unlisted tools, methods and server requests are refused; resources and prompts off by default | The policy author can allow too much (`"*"`) |
| Argument injection | JSON Schema validation, per-argument types and patterns, unknown arguments refused, path containment | Only tools with rules get more than schema checks. A permissive schema permits a lot |
| Data exfiltration through arguments | Known credential formats refused; custom patterns; logs redacted | Encoded, split or unrecognised secrets pass. Ordinary private data is not detected |
| Tool shadowing | A tool name belongs to the first server that registers it; duplicates in one list are blocked | The first server wins, even if it is the malicious one. Needs a shared state directory |
| Resource exhaustion | Rate limits, argument size limit, HTTP session and body limits | No limit on response time. A hostile schema `pattern` can make validation very slow |

## Protocol-level defences

- Messages that are not valid single JSON-RPC messages are rejected. Over HTTP, the SDK
  splits batches and every message is checked on its own.
- A forwarded `tools/call` is rebuilt from the fields that were checked; of the request
  metadata only a short progress token survives. Tool lists and the initialize result are
  rebuilt the same way on the way back.
- Responses the client did not ask for are dropped.
- The child server receives a minimal environment plus the variables the policy names.
- HTTP mode checks `Host` and `Origin`, and requires a bearer token off loopback.

## Out of scope

- A malicious server's own actions. A stdio server runs as your user and can read files or
  open connections without going through MCP. Sandbox untrusted servers separately.
- Time-of-check to time-of-use races on the filesystem, for example a symlink swapped
  after the path check.
- A compromised client or host, which can bypass the gateway or edit its database.
- Transport security: use HTTPS for remote servers, and a TLS proxy in front of `--listen`.
