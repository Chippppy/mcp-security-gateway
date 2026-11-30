import fs from 'fs';
import readline from 'readline';
import tty from 'tty';
import { Policy } from '../config/policy';

export interface ApprovalRequest {
  server: string;
  tool: string;
  arguments: unknown;
}

export interface Approver {
  /** Resolves true only on an explicit approval. Errors and timeouts resolve false. */
  request(info: ApprovalRequest): Promise<boolean>;
}

export const denyAll: Approver = { request: async () => false };

/** Escapes everything outside printable ASCII so a prompt cannot be visually spoofed. */
export const printable = (text: string) =>
  text.replace(/[^\x20-\x7e]/g, c => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`);

const MAX_PROMPT_ARGUMENTS = 4000;

export interface Terminal {
  input: NodeJS.ReadableStream & { destroy(): void };
  output: NodeJS.WritableStream & { destroy(): void };
}

function openControllingTerminal(): Terminal {
  const fd = fs.openSync('/dev/tty', 'r+');
  const input = new tty.ReadStream(fd);
  const output = new tty.WriteStream(fs.openSync('/dev/tty', 'w'));
  return { input, output };
}

/** Prompts on the controlling terminal. stdin and stdout carry MCP and are never used. */
export class TtyApprover implements Approver {
  private queue: Promise<unknown> = Promise.resolve();

  constructor(
    private timeoutMs: number,
    private open: () => Terminal = openControllingTerminal,
  ) {}

  request(info: ApprovalRequest): Promise<boolean> {
    const result = this.queue.then(() => this.prompt(info));
    this.queue = result;
    return result;
  }

  private async prompt(info: ApprovalRequest): Promise<boolean> {
    const args = printable(JSON.stringify(info.arguments));
    // Never ask someone to approve text they cannot see in full.
    if (args.length > MAX_PROMPT_ARGUMENTS) return false;
    let terminal: Terminal;
    try {
      terminal = this.open();
    } catch {
      return false;
    }
    const rl = readline.createInterface({ input: terminal.input, output: terminal.output, terminal: false });
    let timer: NodeJS.Timeout | undefined;
    try {
      return await new Promise<boolean>(resolve => {
        timer = setTimeout(() => resolve(false), this.timeoutMs);
        rl.once('close', () => resolve(false));
        terminal.input.once('error', () => resolve(false));
        terminal.output.write(
          `\n[mcp-gateway] Approve ${printable(info.server)}:${printable(info.tool)}\n  arguments: ${args}\n  (y/N) `,
        );
        rl.once('line', answer => resolve(answer.trim().toLowerCase() === 'y'));
      });
    } finally {
      clearTimeout(timer);
      rl.close();
      terminal.input.destroy();
      terminal.output.destroy();
    }
  }
}

/** POSTs the request as JSON and approves only on a 2xx reply of {"approved": true}. */
export class WebhookApprover implements Approver {
  constructor(
    private url: string,
    private timeoutMs: number,
  ) {}

  async request(info: ApprovalRequest): Promise<boolean> {
    try {
      const response = await fetch(this.url, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(info),
        redirect: 'error',
        signal: AbortSignal.timeout(this.timeoutMs),
      });
      if (!response.ok) return false;
      const body = (await response.json()) as { approved?: unknown };
      return body?.approved === true;
    } catch {
      return false;
    }
  }
}

export function createApprover(config: Policy['approval']): Approver {
  const timeoutMs = config.timeoutSeconds * 1000;
  if (config.method === 'tty') return new TtyApprover(timeoutMs);
  if (config.method === 'webhook') return new WebhookApprover(config.url!, timeoutMs);
  return denyAll;
}
