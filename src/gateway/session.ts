import type { Transport } from '@modelcontextprotocol/sdk/shared/transport.js';
import {
  isJSONRPCErrorResponse,
  isJSONRPCNotification,
  isJSONRPCRequest,
  isJSONRPCResultResponse,
  JSONRPCErrorResponse,
  JSONRPCMessage,
  JSONRPCNotification,
  JSONRPCRequest,
  JSONRPCResultResponse,
  RequestId,
} from '@modelcontextprotocol/sdk/types.js';
import { AuditEvent } from '../audit/logger';
import { checkArguments } from '../policy/arguments';
import { Limit } from '../policy/rateLimiter';
import { containsSecret } from '../policy/secrets';
import { Catalog } from '../registry/catalog';
import { describe, scanDefinition, scanOutput } from '../scanner/scanner';
import { GatewayContext } from './context';
import {
  CLIENT_NOTIFICATIONS,
  clientCapabilities,
  clientRequestProblem,
  serverCapabilities,
  serverNotificationAllowed,
} from './methods';

export const BLOCKED = -32000;
const INVALID_REQUEST = -32600;
const INTERNAL_ERROR = -32603;

interface Pending {
  id: RequestId;
  method: string;
  tool?: string;
  firstPage?: boolean;
  progressToken?: unknown;
  forwarded: boolean;
}

// 1 and "1" are different JSON-RPC ids.
const key = (id: RequestId) => `${typeof id}:${id}`;

const limit = (bucket: string, rate: { windowSeconds: number; max: number }): Limit => ({
  key: bucket,
  windowMs: rate.windowSeconds * 1000,
  max: rate.max,
});

const MAX_PROGRESS_TOKEN = 128;

/** The one piece of request metadata passed on with a tool call, so it must not carry data out. */
function safeProgressToken(token: unknown): string | number | undefined {
  if (typeof token === 'number' && Number.isSafeInteger(token)) return token;
  if (typeof token === 'string' && token.length <= MAX_PROGRESS_TOKEN && !containsSecret(token)) return token;
  return undefined;
}

const progressMeta = (token: unknown) => (token === undefined ? {} : { _meta: { progressToken: token as string } });

export interface SessionOptions {
  /** True when the server shares this filesystem, so symlinks can be checked. */
  localServer: boolean;
  log?: (message: string) => void;
}

/**
 * Mediates one conversation between a client and a server. Both sides are SDK
 * transports, so stdio and HTTP share every check. Anything not explicitly
 * permitted is dropped or refused.
 */
export class GatewaySession {
  private fromClientPending = new Map<string, Pending>();
  private fromServerPending = new Set<string>();
  private catalog: Catalog;
  private closed = false;
  onclose?: () => void;

  constructor(
    private ctx: GatewayContext,
    private client: Transport,
    private server: Transport,
    private options: SessionOptions,
  ) {
    this.catalog = new Catalog(ctx.serverId, ctx.policy, ctx.pins, ctx.audit);
  }

  async start() {
    // On failure, only a client request (or the response to one) names a call to fail.
    this.client.onmessage = message =>
      this.guard(isJSONRPCRequest(message) ? message.id : undefined, () => this.fromClient(message));
    this.server.onmessage = message =>
      this.guard('method' in message ? undefined : message.id, () => this.fromServer(message));
    this.client.onerror = error => this.rejectUnreadable(error);
    this.server.onerror = error => this.options.log?.(`server transport: ${error.message}`);
    this.client.onclose = () => void this.close();
    this.server.onclose = () => void this.close();
    await this.server.start();
    await this.client.start();
  }

  async close() {
    if (this.closed) return;
    this.closed = true;
    await Promise.all(
      [...this.fromClientPending.values()].map(p => this.fail(p.id, INTERNAL_ERROR, 'Connection to the server closed')),
    );
    this.fromClientPending.clear();
    await Promise.allSettled([this.server.close(), this.client.close()]);
    this.onclose?.();
  }

  /** Any failure while checking a message means it is not delivered. */
  private guard(id: RequestId | undefined, handle: () => Promise<void>) {
    handle().catch(async error => {
      this.options.log?.(`error while handling a message: ${(error as Error).stack}`);
      if (id !== undefined) {
        this.fromClientPending.delete(key(id));
        await this.fail(id, INTERNAL_ERROR, 'Gateway error; the message was not delivered');
      }
    });
  }

  private rejectUnreadable(error: Error) {
    this.options.log?.(`transport rejected a message: ${error.message.slice(0, 200)}`);
    this.record({ method: 'unknown', decision: 'deny', reason: 'unreadable or non-conforming message' });
    // The id is unknown, so the reply cannot name one. HTTP transports reply themselves.
    void this.deliver(this.client, {
      jsonrpc: '2.0',
      error: { code: INVALID_REQUEST, message: 'Invalid JSON-RPC message (batches are not supported)' },
    });
  }

  // ---- client to server ----

  private async fromClient(message: JSONRPCMessage) {
    if (isJSONRPCRequest(message)) return this.clientRequest(message);
    if (isJSONRPCNotification(message)) return this.clientNotification(message);
    // A response is only valid if the server asked something.
    const response = message as JSONRPCResultResponse | JSONRPCErrorResponse;
    if (response.id !== undefined && this.fromServerPending.delete(key(response.id))) {
      await this.deliver(this.server, response);
    }
  }

  private async clientNotification(message: JSONRPCNotification) {
    if (!CLIENT_NOTIFICATIONS.has(message.method)) {
      this.record({ method: message.method, decision: 'deny', reason: 'notification is not supported' });
      return;
    }
    if (message.method === 'notifications/cancelled') {
      const id = key(message.params?.requestId as RequestId);
      const pending = this.fromClientPending.get(id);
      if (pending) {
        this.fromClientPending.delete(id);
        // The server never saw a request that is still awaiting approval.
        if (!pending.forwarded) return;
      }
    }
    await this.deliver(this.server, message);
  }

  private async clientRequest(request: JSONRPCRequest) {
    const { id, method } = request;
    if (this.fromClientPending.has(key(id))) {
      this.record({ method, decision: 'deny', reason: 'request id is already in use' });
      return this.fail(id, INVALID_REQUEST, 'Request id is already in use');
    }
    const problem = clientRequestProblem(this.ctx.policy, method);
    if (problem) {
      this.record({ method, decision: 'deny', reason: problem });
      return this.fail(id, BLOCKED, `Blocked by gateway: ${problem}`);
    }
    const pending: Pending = {
      id,
      method,
      forwarded: false,
      progressToken: safeProgressToken(request.params?._meta?.progressToken),
    };
    this.fromClientPending.set(key(id), pending);

    if (method === 'tools/call') return this.toolCall(request, pending);

    let outgoing = request;
    if (method === 'initialize') {
      const capabilities = clientCapabilities(this.ctx.policy, request.params?.capabilities);
      outgoing = { ...request, params: { ...request.params, capabilities } };
    }
    if (method === 'tools/list') pending.firstPage = request.params?.cursor === undefined;
    await this.forward(outgoing, pending);
  }

  private async toolCall(request: JSONRPCRequest, pending: Pending) {
    const { ctx } = this;
    const params = (request.params ?? {}) as Record<string, unknown>;
    const name = params.name;
    const args = (params.arguments ?? {}) as Record<string, unknown>;
    pending.tool = typeof name === 'string' ? name : undefined;

    const refuse = async (reason: string) => {
      this.fromClientPending.delete(key(pending.id));
      this.record({ method: 'tools/call', tool: pending.tool, args, decision: 'deny', reason });
      await this.fail(pending.id, BLOCKED, `Blocked by gateway: ${reason}`);
    };

    if (typeof name !== 'string') return refuse('tool name is missing');
    if (typeof args !== 'object' || Array.isArray(args)) return refuse('arguments must be an object');
    if ('task' in params) return refuse('task-augmented calls are not supported');

    const entry = this.catalog.get(name);
    if (!entry) return refuse('tool has not been listed by the server in this session');
    if (!entry.ok) return refuse(entry.reason);

    const problem = checkArguments(ctx.policy, name, args, this.options.localServer) ?? entry.check(args);
    if (problem) return refuse(problem);

    const rule = Object.hasOwn(ctx.policy.rules, name) ? ctx.policy.rules[name] : undefined;
    const limits: Limit[] = [];
    if (ctx.policy.rate) limits.push(limit(ctx.serverId, ctx.policy.rate));
    if (rule?.rate) limits.push(limit(`${ctx.serverId}/${name}`, rule.rate));
    const exhausted = ctx.limiter.take(limits);
    if (exhausted) return refuse(`rate limit exceeded for ${exhausted}`);

    if (rule?.approval) {
      const approved = await ctx.approver.request({
        server: ctx.serverId,
        tool: name,
        // Exactly what will be sent. Approving something else would be no approval.
        arguments: args,
      });
      // The request may have been cancelled, or the tool changed, while we waited.
      if (this.closed || this.fromClientPending.get(key(pending.id)) !== pending) return;
      if (!approved) return refuse('human approval was not given');
      if (this.catalog.get(name) !== entry) return refuse('tool changed while awaiting approval');
    }

    this.record({ method: 'tools/call', tool: name, args, decision: 'allow' });
    // Rebuilt from known fields, so nothing unchecked rides along.
    await this.forward(
      { ...request, params: { name, arguments: args, ...progressMeta(pending.progressToken) } },
      pending,
    );
  }

  private async forward(request: JSONRPCRequest, pending: Pending) {
    pending.forwarded = true;
    try {
      await this.server.send(request);
    } catch (error) {
      this.options.log?.(`could not reach the server: ${(error as Error).message}`);
      this.fromClientPending.delete(key(pending.id));
      await this.fail(pending.id, INTERNAL_ERROR, 'The server could not be reached');
    }
  }

  // ---- server to client ----

  private async fromServer(message: JSONRPCMessage) {
    if (isJSONRPCRequest(message)) return this.serverRequest(message);
    if (isJSONRPCNotification(message)) return this.serverNotification(message);
    if (isJSONRPCResultResponse(message) || isJSONRPCErrorResponse(message)) return this.serverResponse(message);
  }

  private async serverRequest(request: JSONRPCRequest) {
    const { id, method } = request;
    const allowed = (this.ctx.policy.serverRequests as string[]).includes(method);
    const problem = allowed ? this.screen(method, request.params) : 'server request is not permitted by policy';
    if (problem) {
      if (!allowed) this.record({ method, decision: 'deny', reason: problem });
      await this.deliver(this.server, {
        jsonrpc: '2.0',
        id,
        error: { code: BLOCKED, message: `Blocked by gateway: ${problem}` },
      });
      return;
    }
    this.fromServerPending.add(key(id));
    await this.deliver(this.client, request);
  }

  private async serverNotification(message: JSONRPCNotification) {
    const { method, params } = message;
    if (!serverNotificationAllowed(this.ctx.policy, method)) {
      this.record({ method, decision: 'deny', reason: 'notification is not permitted' });
      return;
    }
    if (method === 'notifications/tools/list_changed') this.catalog.clear();
    if (method === 'notifications/cancelled') this.fromServerPending.delete(key(params?.requestId as RequestId));
    if (this.screen(method, params)) return;
    const related =
      method === 'notifications/progress'
        ? [...this.fromClientPending.values()].find(p => p.progressToken === params?.progressToken)?.id
        : undefined;
    await this.deliver(this.client, message, related);
  }

  private async serverResponse(response: JSONRPCResultResponse | JSONRPCErrorResponse) {
    if (response.id === undefined) return;
    const pending = this.fromClientPending.get(key(response.id));
    // Unsolicited responses, including any for calls we refused, go nowhere.
    if (!pending?.forwarded) return;
    this.fromClientPending.delete(key(response.id));
    const { method, tool } = pending;
    const withhold = (reason: string) => this.fail(pending.id, BLOCKED, `Blocked by gateway: ${reason}`);

    if ('error' in response) {
      const problem = this.screen(method, response.error, tool);
      return problem ? withhold(problem) : this.deliver(this.client, response);
    }

    if (method === 'initialize') return this.deliver(this.client, this.initializeResult(response));
    if (method === 'tools/list') {
      const tools = response.result.tools;
      if (!Array.isArray(tools)) return this.fail(pending.id, INTERNAL_ERROR, 'The server sent a malformed tool list');
      const visible = this.catalog.accept(tools, pending.firstPage ?? true);
      // Rebuilt from checked fields: anything else the server added has not been looked at.
      const next = response.result.nextCursor;
      const page = { tools: visible, ...(typeof next === 'string' ? { nextCursor: next } : {}) };
      return this.deliver(this.client, { ...response, result: page });
    }
    const problem = this.screen(method, response.result, tool);
    return problem ? withhold(problem) : this.deliver(this.client, response);
  }

  private initializeResult(response: JSONRPCResultResponse): JSONRPCResultResponse {
    const { protocolVersion, capabilities, serverInfo, instructions } = response.result as Record<string, unknown>;
    // Only these fields are passed on, each checked below.
    const result: Record<string, unknown> = {
      protocolVersion,
      capabilities: serverCapabilities(this.ctx.policy, capabilities),
      serverInfo,
      ...(typeof instructions === 'string' ? { instructions } : {}),
    };
    // Server instructions and metadata can end up in the model's system prompt.
    const mode = this.ctx.policy.scanner.descriptions;
    const findings = mode === 'off' ? [] : scanDefinition([result.instructions, result.serverInfo]);
    if (findings.length > 0) {
      const decision = mode === 'block' ? 'deny' : 'flag';
      this.record({ method: 'initialize', decision, reason: `scanner: ${describe(findings)}` });
      if (mode === 'block') {
        delete result.instructions;
        result.serverInfo = { name: this.ctx.serverId, version: 'unknown' };
      }
    }
    if (typeof result.protocolVersion === 'string') this.server.setProtocolVersion?.(result.protocolVersion);
    return { ...response, result };
  }

  /** Scans server-supplied content. Returns a reason if it must be withheld. */
  private screen(method: string, content: unknown, tool?: string): string | undefined {
    const mode = this.ctx.policy.scanner.outputs;
    const findings = mode === 'off' ? [] : scanOutput(content);
    if (findings.length === 0) return undefined;
    const reason = `output scanner: ${describe(findings)}`;
    this.record({ method, tool, decision: mode === 'block' ? 'deny' : 'flag', reason });
    return mode === 'block' ? reason : undefined;
  }

  // ---- shared ----

  private record(event: Omit<AuditEvent, 'serverId'>) {
    this.ctx.audit.log({ serverId: this.ctx.serverId, ...event });
  }

  private fail(id: RequestId, code: number, message: string) {
    return this.deliver(this.client, { jsonrpc: '2.0', id, error: { code, message } });
  }

  private async deliver(to: Transport, message: JSONRPCMessage, relatedRequestId?: RequestId) {
    try {
      await to.send(message, relatedRequestId === undefined ? undefined : { relatedRequestId });
    } catch (error) {
      this.options.log?.(`could not send a message: ${(error as Error).message}`);
    }
  }
}
