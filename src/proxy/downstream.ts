import { getDefaultEnvironment, StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import type { Transport } from '@modelcontextprotocol/sdk/shared/transport.js';

export type Downstream =
  | { kind: 'stdio'; command: string; args: string[] }
  | { kind: 'http'; url: URL; bearerToken?: string };

/**
 * A child process receives only a minimal environment plus the variables named in
 * the policy, so credentials in the gateway's environment do not leak into it.
 */
export function connectDownstream(downstream: Downstream, passEnv: string[]): Transport {
  if (downstream.kind === 'http') {
    const headers: Record<string, string> = {};
    if (downstream.bearerToken) headers.authorization = `Bearer ${downstream.bearerToken}`;
    return new StreamableHTTPClientTransport(downstream.url, { requestInit: { headers } });
  }
  const env = getDefaultEnvironment();
  for (const name of passEnv) {
    const value = process.env[name];
    if (value !== undefined) env[name] = value;
  }
  return new StdioClientTransport({ command: downstream.command, args: downstream.args, env, stderr: 'inherit' });
}
