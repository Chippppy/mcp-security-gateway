# Architecture

```mermaid
flowchart LR
    C[MCP client] <-->|stdio or HTTP| S
    subgraph Gateway
      S[GatewaySession] --> P[Policy: methods, arguments, rate limits]
      S --> R[Catalog: allowlist, shadowing, scanner, pins]
      S --> A[Approval: terminal or webhook]
      R --> D[(SQLite: pins and audit log)]
      S --> D
    end
    S <-->|stdio or HTTP| M[MCP server]
```

The core (`src/gateway/session.ts`) talks only to the MCP SDK's `Transport` interface, so
stdio and Streamable HTTP share every check.

## A tool listing

For each tool, in order: well-formed, listed once, allowed by policy, schema compiles,
name not owned by another server, scanner, pin. Tools that fail are removed from the
response and remembered with the reason.

## A tool call

1. The tool must be one the server listed in this session and that passed those checks.
2. Server-wide argument rules, then per-tool rules, then the tool's JSON Schema.
3. Rate limits.
4. Human approval, if the rule asks for it. Afterwards the gateway checks that the request
   was not cancelled and the tool did not change.
5. The request is logged, rebuilt from checked fields and forwarded.

## A response

It must match a request the gateway forwarded. Tool lists go through the catalog; all other
results and errors go through the output scanner. Withheld content becomes an error, so the
client is never left waiting.

If a check throws, for instance because the audit log cannot be written, the message is not
delivered.

## Layout

| Path | Contents |
|---|---|
| `src/gateway/` | Session mediation and permitted methods |
| `src/proxy/` | stdio and HTTP front ends, server connections |
| `src/policy/` | Argument, path, schema, rate and approval checks |
| `src/registry/` | Tool catalog and pin store |
| `src/scanner/` | Heuristic rules |
| `src/audit/` | Audit log and redaction |
| `src/config/` | Policy schema |
