import crypto from 'crypto';
import http from 'http';
import { AddressInfo } from 'net';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { isInitializeRequest } from '@modelcontextprotocol/sdk/types.js';
import { GatewayContext } from '../gateway/context';
import { GatewaySession } from '../gateway/session';
import { connectDownstream, Downstream } from './downstream';

export interface HttpOptions {
  host: string;
  port: number;
  /** Required unless listening on a loopback address. */
  bearerToken?: string;
  /** Host header values accepted in addition to the loopback names. */
  allowedHosts?: string[];
  maxSessions?: number;
  idleTimeoutMs?: number;
  log?: (message: string) => void;
}

const LOOPBACK = ['127.0.0.1', 'localhost', '::1'];
const MAX_BODY_BYTES = 1024 * 1024;

const digest = (value: string) => crypto.createHash('sha256').update(value).digest();

function reply(res: http.ServerResponse, status: number, message: string) {
  res.writeHead(status, { 'content-type': 'application/json' });
  res.end(JSON.stringify({ jsonrpc: '2.0', error: { code: -32000, message }, id: null }));
}

async function readJson(req: http.IncomingMessage): Promise<unknown> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of req) {
    size += (chunk as Buffer).length;
    if (size > MAX_BODY_BYTES) throw new Error('request body is too large');
    chunks.push(chunk as Buffer);
  }
  return JSON.parse(Buffer.concat(chunks).toString('utf-8'));
}

/** Streamable HTTP endpoint at /mcp. Each client session gets its own server connection. */
export async function runHttp(ctx: GatewayContext, downstream: Downstream, options: HttpOptions) {
  if (!LOOPBACK.includes(options.host) && !options.bearerToken) {
    throw new Error('A bearer token is required when listening on a non-loopback address');
  }
  const maxSessions = options.maxSessions ?? 16;
  const sessions = new Map<string, { transport: StreamableHTTPServerTransport; session: GatewaySession; seen: number }>();
  let opening = 0;

  const server = http.createServer((req, res) => {
    handle(req, res).catch(error => {
      options.log?.(`http: ${(error as Error).message}`);
      if (!res.headersSent) reply(res, 400, 'Bad request');
    });
  });

  async function handle(req: http.IncomingMessage, res: http.ServerResponse) {
    // Host and Origin checks stop web pages reaching a local gateway (DNS rebinding).
    const { port } = server.address() as AddressInfo;
    const hosts = [...LOOPBACK.map(h => `${h.includes(':') ? `[${h}]` : h}:${port}`), ...(options.allowedHosts ?? [])];
    if (!req.headers.host || !hosts.includes(req.headers.host)) return reply(res, 403, 'Host is not allowed');
    const origin = req.headers.origin;
    if (origin !== undefined && !hosts.some(h => origin === `http://${h}` || origin === `https://${h}`)) {
      return reply(res, 403, 'Origin is not allowed');
    }
    if (options.bearerToken) {
      const given = req.headers.authorization ?? '';
      if (!crypto.timingSafeEqual(digest(given), digest(`Bearer ${options.bearerToken}`))) {
        return reply(res, 401, 'Unauthorized');
      }
    }
    if (new URL(req.url ?? '/', 'http://gateway').pathname !== '/mcp') return reply(res, 404, 'Not found');

    const sessionId = req.headers['mcp-session-id'];
    if (typeof sessionId === 'string') {
      const existing = sessions.get(sessionId);
      if (!existing) return reply(res, 404, 'Session not found');
      existing.seen = Date.now();
      return existing.transport.handleRequest(req, res);
    }

    if (req.method !== 'POST') return reply(res, 400, 'A session is required');
    const body = await readJson(req);
    // Only a lone initialize request may open a session and start a server.
    if (Array.isArray(body) || !isInitializeRequest(body)) return reply(res, 400, 'A session is required');
    if (sessions.size + opening >= maxSessions) return reply(res, 503, 'Too many sessions');

    opening++;
    try {
      const transport: StreamableHTTPServerTransport = new StreamableHTTPServerTransport({
        sessionIdGenerator: () => crypto.randomUUID(),
        onsessioninitialized: id => {
          sessions.set(id, { transport, session, seen: Date.now() });
        },
      });
      const session: GatewaySession = new GatewaySession(ctx, transport, connectDownstream(downstream, ctx.policy.env), {
        localServer: downstream.kind === 'stdio',
        log: options.log,
      });
      session.onclose = () => {
        if (transport.sessionId) sessions.delete(transport.sessionId);
      };
      try {
        await session.start();
        await transport.handleRequest(req, res, body);
      } finally {
        // A request the transport rejected never created a session; stop its server.
        if (!transport.sessionId || !sessions.has(transport.sessionId)) await session.close();
      }
    } finally {
      opening--;
    }
  }

  const idleTimeout = options.idleTimeoutMs ?? 30 * 60 * 1000;
  const reaper = setInterval(
    () => {
      for (const entry of sessions.values()) {
        if (Date.now() - entry.seen > idleTimeout) void entry.session.close();
      }
    },
    Math.min(idleTimeout, 60_000),
  );
  reaper.unref();

  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(options.port, options.host, resolve);
  });

  return {
    port: (server.address() as AddressInfo).port,
    async close() {
      clearInterval(reaper);
      await Promise.all([...sessions.values()].map(s => s.session.close()));
      server.closeAllConnections();
      await new Promise(resolve => server.close(resolve));
    },
  };
}
