#!/usr/bin/env node
import os from 'os';
import path from 'path';
import { parseArgs } from 'util';
import { AuditLogger, Decision } from './audit/logger';
import { loadPolicy } from './config/policy';
import { createContext } from './gateway/context';
import { printable } from './policy/approval';
import { Downstream } from './proxy/downstream';
import { runHttp } from './proxy/httpProxy';
import { runStdio } from './proxy/stdioProxy';
import { PinStore } from './registry/pinStore';
import { openState } from './state/db';

const USAGE = `mcp-gateway: policy enforcement between an MCP client and server

  run --policy FILE --server ID [options] -- COMMAND [ARG...]   proxy a local stdio server
  run --policy FILE --server ID --url URL [options]             proxy a Streamable HTTP server
      --bearer-env NAME      send the token in $NAME to the HTTP server
      --listen HOST:PORT     accept clients over HTTP instead of stdio
      --token-env NAME       require the bearer token in $NAME from HTTP clients
      --allowed-host H:P     extra Host header to accept (repeatable)

  pins list                                  show pinned and pending tools
  pins show SERVER TOOL                      show approved and pending definitions
  pins approve SERVER TOOL HASH              approve the pending definition
  audit [--limit N] [--decision deny]        show the audit log, newest first

  --state-dir DIR   default $MCP_GATEWAY_STATE or ~/.local/state/mcp-gateway
`;

// stdout carries the protocol, so diagnostics go to stderr.
const log = (message: string) => process.stderr.write(`[mcp-gateway] ${printable(message)}\n`);

const fromEnv = (name: string | undefined) => {
  if (name === undefined) return undefined;
  const value = process.env[name];
  if (!value) throw new Error(`Environment variable ${name} is not set`);
  return value;
};

async function main(argv: string[]) {
  const separator = argv.indexOf('--');
  const own = separator === -1 ? argv : argv.slice(0, separator);
  const command = separator === -1 ? [] : argv.slice(separator + 1);
  const { values, positionals } = parseArgs({
    args: own,
    allowPositionals: true,
    options: {
      policy: { type: 'string' },
      server: { type: 'string' },
      url: { type: 'string' },
      listen: { type: 'string' },
      'bearer-env': { type: 'string' },
      'token-env': { type: 'string' },
      'allowed-host': { type: 'string', multiple: true },
      'state-dir': { type: 'string' },
      limit: { type: 'string', default: '50' },
      decision: { type: 'string' },
      help: { type: 'boolean', short: 'h' },
    },
  });
  const stateDir =
    values['state-dir'] ?? process.env.MCP_GATEWAY_STATE ?? path.join(os.homedir(), '.local/state/mcp-gateway');
  const [verb, action, serverId, tool, hash] = positionals;

  if (verb === 'run') {
    if (!values.policy || !values.server) throw new Error('run needs --policy and --server');
    if (Boolean(values.url) === command.length > 0) throw new Error('Give either --url or a command after "--"');
    const downstream: Downstream = values.url
      ? { kind: 'http', url: new URL(values.url), bearerToken: fromEnv(values['bearer-env']) }
      : { kind: 'stdio', command: command[0], args: command.slice(1) };
    const ctx = createContext(loadPolicy(values.policy), values.server, stateDir);
    if (!values.listen) {
      await runStdio(ctx, downstream, log);
      return;
    }
    const match = /^(?:\[(.+)\]|([^:]+)):(\d+)$/.exec(values.listen);
    if (!match) throw new Error('--listen expects HOST:PORT');
    const host = match[1] ?? match[2];
    const proxy = await runHttp(ctx, downstream, {
      host,
      port: Number(match[3]),
      bearerToken: fromEnv(values['token-env']),
      allowedHosts: values['allowed-host'],
      log,
    });
    log(`listening on ${host}:${proxy.port}/mcp`);
    for (const signal of ['SIGINT', 'SIGTERM'] as const) {
      process.once(signal, () => void proxy.close().then(() => process.exit(0)));
    }
    return;
  }

  if (verb === 'pins') {
    const pins = new PinStore(openState(stateDir));
    if (action === 'list') {
      for (const pin of pins.list()) {
        const state = pin.pendingHash ? `pending ${pin.pendingHash}` : 'approved';
        console.log(`${printable(pin.serverId)}\t${printable(pin.tool)}\t${state}`);
      }
      return;
    }
    if (action === 'show' && tool) {
      const pin = pins.get(serverId, tool);
      if (!pin) throw new Error('No such pin');
      console.log(`approved: ${pin.hash ?? '-'}\n  ${printable(pin.definition ?? '(none)')}`);
      console.log(`pending:  ${pin.pendingHash ?? '-'}\n  ${printable(pin.pendingDefinition ?? '(none)')}`);
      return;
    }
    if (action === 'approve' && hash) {
      if (!pins.approve(serverId, tool, hash)) {
        throw new Error('Nothing approved: give the full hash of the pending definition');
      }
      console.log('Approved. Restart the client session or refresh its tool list.');
      return;
    }
  }

  if (verb === 'audit') {
    const rows = new AuditLogger(openState(stateDir)).query(Number(values.limit), values.decision as Decision);
    for (const r of rows) {
      const fields = [new Date(r.timestamp).toISOString(), r.serverId, r.decision, r.method, r.tool, r.reason, r.args];
      console.log(fields.map(f => printable(String(f ?? '-'))).join('\t'));
    }
    return;
  }

  process.stderr.write(USAGE);
  process.exit(values.help ? 0 : 2);
}

main(process.argv.slice(2)).catch(error => {
  log((error as Error).message);
  process.exit(1);
});
