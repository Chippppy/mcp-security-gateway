import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { GatewayContext } from '../gateway/context';
import { GatewaySession } from '../gateway/session';
import { connectDownstream, Downstream } from './downstream';

/** Serves one client over this process's stdin and stdout. */
export async function runStdio(ctx: GatewayContext, downstream: Downstream, log: (m: string) => void) {
  const session = new GatewaySession(
    ctx,
    new StdioServerTransport(),
    connectDownstream(downstream, ctx.policy.env),
    { localServer: downstream.kind === 'stdio', log },
  );
  session.onclose = () => process.exit(0);
  // The SDK transport does not report end of input.
  process.stdin.once('end', () => void session.close());
  for (const signal of ['SIGINT', 'SIGTERM'] as const) process.once(signal, () => void session.close());
  await session.start();
  return session;
}
