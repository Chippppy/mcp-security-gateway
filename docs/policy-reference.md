# Policy reference

A YAML file. Unknown keys and invalid values stop the gateway at start-up. Regular
expressions are JavaScript syntax and ignore case.

## Top level

| Key | Default | Meaning |
|---|---|---|
| `version` | required | Must be `1` |
| `redactKeys` | `password, token, secret, api_key, authorization` | Argument keys hidden in the audit log |
| `approval` | `{ method: deny }` | How approvals are obtained |
| `servers` | required | One entry per server ID given to `--server` |

### `approval`

| Key | Default | Meaning |
|---|---|---|
| `method` | `deny` | `deny`, `tty` or `webhook` |
| `url` | | Webhook address |
| `timeoutSeconds` | `60` | No answer in time means refused |

`tty` prompts on `/dev/tty`. Terminal-based agents share that terminal, so prefer a webhook
with them. A webhook receives `{"server", "tool", "arguments"}` and approves only by
answering with a 2xx status and `{"approved": true}`. The approver sees the arguments
exactly as they will be sent, including anything that is redacted in logs, so treat the
webhook as trusted.

## Server entry

| Key | Default | Meaning |
|---|---|---|
| `tools.allow` | required | Permitted tool names; `"*"` for all |
| `tools.deny` | `[]` | Refused even if allowed |
| `pinning` | `first-use` | `first-use`, `manual` (approve every new tool) or `off` |
| `scanner.descriptions` | `block` | `block`, `flag` (log only) or `off` |
| `scanner.outputs` | `block` | Same, for results, errors, notifications and server requests |
| `resources` | `false` | Allow resource methods |
| `prompts` | `false` | Allow prompt methods |
| `serverRequests` | `[ping, roots/list]` | Also `sampling/createMessage`, `elicitation/create` |
| `env` | `[]` | Extra environment variables passed to a stdio server |
| `allowSharedToolNames` | `[]` | Names this server may share with another |
| `blockSecretsInArguments` | `true` | Refuse known credential formats |
| `denyInArguments` | `[]` | Patterns refused in any argument key or value |
| `maxArgumentBytes` | `65536` | Size limit for the arguments of one call |
| `rate` | | `{ windowSeconds, max }` shared by all tools |
| `rules` | `{}` | Per-tool rules |

## Tool rule

| Key | Default | Meaning |
|---|---|---|
| `approval` | `false` | Require human approval |
| `rate` | | `{ windowSeconds, max }` for this tool |
| `args` | | Argument rules. When present, unlisted arguments are refused |
| `allowExtraArgs` | `false` | Permit unlisted arguments |

## Argument rule

| Key | Default | Meaning |
|---|---|---|
| `type` | `string` | `string`, `path`, `number`, `boolean` or `any` |
| `multiple` | `false` | The argument is a list; the rule applies to each item |
| `within` | | Required for `path`: absolute directories that may contain it |
| `maxLength` | | Longest permitted string |
| `deny` | `[]` | Refused patterns |

Paths must be absolute and free of `..`. A path rule's `deny` patterns are tested against
the text as sent, its normalised form and, for stdio servers, the file a symlink leads to;
`denyInArguments` sees only the text as sent. For stdio servers, symlinks are resolved on the
gateway's filesystem; for HTTP servers they cannot be.

## Reviewing blocked tools

Changed, unapproved and scanner-flagged definitions are kept as pending.

```bash
mcp-gateway pins list
mcp-gateway pins show SERVER TOOL
mcp-gateway pins approve SERVER TOOL HASH   # the full hash of the definition you reviewed
```

Approving a definition also overrides a scanner finding for that exact definition.
