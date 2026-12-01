// Proves the tests can fail: disables one defence at a time in a scratch copy of
// the project and requires the test suite to go red. Run with: npm run check:defences
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const session = 'src/gateway/session.ts';
const catalog = 'src/registry/catalog.ts';
const methods = 'src/gateway/methods.ts';
const http = 'src/proxy/httpProxy.ts';

// [defence, file, code to find, replacement that disables it]
const defences = [
  ['tool allow and deny lists', catalog, "if (has(policy.tools.deny, tool)) return 'denied by policy';", 'return undefined;'],
  ['unlisted tools refused', session, "if (!entry) return refuse('tool has not been listed by the server in this session');", 'if (!entry) return this.forward(request, pending);'],
  ['hidden tools refused', session, 'if (!entry.ok) return refuse(entry.reason);', 'if (!entry.ok) Object.assign(entry, { ok: true, check: () => undefined });\n    if (!entry.ok) return;'],
  ['argument rules', session, 'checkArguments(ctx.policy, name, args, this.options.localServer) ?? ', ''],
  ['input schema validation', session, ' ?? entry.check(args);', ';'],
  ['dot-dot rejection', 'src/policy/paths.ts', "if (value.split('/').includes('..'))", 'if (false)'],
  ['symlink resolution', 'src/policy/paths.ts', 'if (!resolveSymlinks) return undefined;', 'return undefined;'],
  ['credential blocking', 'src/policy/arguments.ts', 'policy.blockSecretsInArguments && containsSecret(text)', 'false'],
  ['argument size limit', 'src/policy/arguments.ts', '> policy.maxArgumentBytes)', '< 0)'],
  ['unlisted argument rejection', 'src/policy/arguments.ts', 'if (rule.allowExtraArgs) continue;', 'continue;'],
  ['log redaction by key', 'src/audit/logger.ts', "if (sensitive.has(key.toLowerCase())) return '[REDACTED]';", ''],
  ['rate limits', session, 'if (exhausted) return', 'if (exhausted && false) return'],
  ['human approval', session, 'if (!approved) return', 'if (!approved && false) return'],
  ['cancel during approval', session, 'if (this.closed || this.fromClientPending.get(key(pending.id)) !== pending) return;', ''],
  ['description scanner', catalog, "mode === 'off' ? [] : scanDefinition(definition)", '[] as ReturnType<typeof scanDefinition>'],
  ['output scanner', session, "mode === 'off' ? [] : scanOutput(content)", '[] as ReturnType<typeof scanOutput>'],
  ['server instruction scanner', session, 'scanDefinition([result.instructions, result.serverInfo])', 'scanDefinition([])'],
  ['pinning', catalog, 'if (pin?.hash) {', 'if (pin?.hash && false) {'],
  ['shadowing check', catalog, 'if (owner && ', 'if (false && owner && '],
  ['duplicate tool names', catalog, 'const duplicate = names', 'const duplicate = false && names'],
  ['re-listing after list_changed', session, "if (method === 'notifications/tools/list_changed') this.catalog.clear();", ''],
  ['method allowlist', methods, "return 'method is not supported by the gateway';", 'return undefined;'],
  ['resources disabled', methods, "return policy.resources ? undefined : 'resources", "return true ? undefined : 'resources"],
  ['capability filtering', methods, '.filter(([k]) => keys.includes(k))', '.filter(() => keys !== undefined)'],
  ['server request allowlist', session, 'const allowed = (this.ctx.policy.serverRequests as string[]).includes(method);', 'const allowed = true;'],
  ['unsolicited responses', session, 'if (!pending?.forwarded) return;', 'if (!pending) return void (await this.deliver(this.client, response));'],
  ['duplicate request ids', session, 'if (this.fromClientPending.has(key(id))) {', 'if (false) {'],
  ['environment isolation', 'src/proxy/downstream.ts', 'const env = getDefaultEnvironment();', 'const env = { ...(process.env as Record<string, string>) };'],
  ['HTTP Host check', http, 'if (!req.headers.host || !hosts.includes(req.headers.host))', 'if (false)'],
  ['HTTP Origin check', http, 'if (origin !== undefined && ', 'if (false && origin !== undefined && '],
  ['HTTP bearer token', http, 'if (options.bearerToken) {', 'if (false) {'],
  ['orphaned server cleanup', http, 'if (!transport.sessionId || !sessions.has(transport.sessionId)) await session.close();', ''],
  ['asynchronous schemas refused', 'src/policy/schema.ts', "if ('$async' in validate) throw new Error('asynchronous schemas are not supported');\n  return args =>\n    validate(args) === true", 'return args =>\n    validate(args)'],
  ['approver sees real arguments', session, 'arguments: args,\n      });', 'arguments: ctx.audit.redact(args),\n      });'],
  ['tool list rebuilt', session, 'return this.deliver(this.client, { ...response, result: page });', 'return this.deliver(this.client, { ...response, result: { ...response.result, ...page } });'],
  ['initialize result rebuilt', session, 'const result: Record<string, unknown> = {\n      protocolVersion,', 'const result: Record<string, unknown> = {\n      ...response.result,\n      protocolVersion,'],
  ['server capabilities rebuilt', 'src/gateway/methods.ts', 'knownFlags(name, settings)]', '(settings ?? knownFlags(name, settings)) as Capabilities]'],
  ['progress token screened', session, "if (typeof token === 'string' && token.length <= MAX_PROGRESS_TOKEN && !containsSecret(token)) return token;", 'return token as string;'],
  ['whole secret strings redacted', 'src/audit/logger.ts', "return containsSecret(item) ? '[REDACTED]' : item;", "return item.replace(/-----BEGIN [A-Z ]*PRIVATE KEY-----/g, '[REDACTED]');"],
  ['secret argument names redacted', 'src/audit/logger.ts', 'containsSecret(name) ? `[REDACTED KEY ${i}]` : name', 'i < 0 ? String(containsSecret(name)) : name'],
  ['binary fields checked', 'src/scanner/scanner.ts', "return typeof value === 'string' && value.length % 4 === 0 && BASE64.test(value);", 'return value !== BASE64;'],
  ['full hash for approval', 'src/registry/pinStore.ts', 'WHERE server_id = ? AND tool = ? AND pending_hash = ?', "WHERE server_id = ? AND tool = ? AND pending_hash LIKE ? || '%'"],
  ['deny patterns see resolved paths', 'src/policy/arguments.ts', "if (rule.deny.some(p => forms.some(f => p.test(f)))) return", 'if (!forms) return'],
  ['token required off loopback', http, 'if (!LOOPBACK.includes(options.host) && !options.bearerToken)', 'if (false)'],
];

const work = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-gateway-defences-'));
const skip = new Set(['node_modules', 'dist', '.git']);
fs.cpSync(root, work, { recursive: true, filter: source => !skip.has(path.basename(source)) });
fs.symlinkSync(path.join(root, 'node_modules'), path.join(work, 'node_modules'));

const run = args => spawnSync('npx', args, { cwd: work, encoding: 'utf-8', timeout: 300_000 });
let unproven = 0;

for (const [name, file, find, replacement] of defences) {
  const target = path.join(work, file);
  const original = fs.readFileSync(target, 'utf-8');
  if (!original.includes(find)) {
    console.log(`STALE     ${name}: code to disable was not found`);
    unproven++;
    continue;
  }
  fs.writeFileSync(target, original.replace(find, () => replacement));
  const build = run(['tsc']);
  if (build.status !== 0) {
    console.log(`BUILD     ${name}: ${build.stdout.split('\n')[0]}`);
    unproven++;
  } else {
    const result = run(['jest', '--silent']);
    const summary = /^Tests:.*$/m.exec(result.stderr)?.[0] ?? '';
    console.log(`${result.status === 0 ? 'UNTESTED ' : 'covered  '} ${name}  ${summary}`);
    if (result.status === 0) unproven++;
  }
  fs.writeFileSync(target, original);
}

fs.rmSync(work, { recursive: true, force: true });
console.log(`\n${defences.length - unproven}/${defences.length} defences have a test that fails without them.`);
process.exit(unproven === 0 ? 0 : 1);
