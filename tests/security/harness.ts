import { ChildProcessWithoutNullStreams, spawn } from 'child_process';
import fs from 'fs';
import os from 'os';
import path from 'path';
import readline from 'readline';

export const ROOT = path.resolve(__dirname, '../..');
export const FIXTURES = path.join(ROOT, 'tests/fixtures');

export type Message = Record<string, any>;
export type Tool = { name: string; description: string; inputSchema: unknown };

export const tool = (name: string, description = `The ${name} tool`): Tool => ({
  name,
  description,
  inputSchema: { type: 'object' },
});

/** A working directory that survives gateway restarts (audit log, future pin store). */
export function makeWorkspace(): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-gw-'));
}

/** Runs the built gateway in front of the probe server and speaks JSON-RPC to it. */
export class Gateway {
  private proc: ChildProcessWithoutNullStreams;
  private inbox: Message[] = [];
  private waiters: (() => void)[] = [];
  private nextId = 1;
  private readonly logPath: string;
  private readonly toolsPath: string;

  constructor(workspace: string, tools: Tool[], serverId = 'probe', policy = path.join(FIXTURES, 'policy.yaml')) {
    this.logPath = path.join(workspace, 'forwarded.jsonl');
    this.toolsPath = path.join(workspace, 'tools.json');
    fs.writeFileSync(this.logPath, '');
    this.setTools(tools);
    const args = [
      path.join(ROOT, 'dist/main.js'),
      'run',
      '--policy', policy,
      '--server', serverId,
      '--state-dir', workspace,
      '--',
      'node', path.join(FIXTURES, 'probe-server.js'),
    ];
    this.proc = spawn('node', args, {
      cwd: workspace,
      env: { ...process.env, PROBE_LOG: this.logPath, PROBE_TOOLS: this.toolsPath, GATEWAY_ONLY_VALUE: 'private' },
    });
    this.proc.stderr.resume();
    readline.createInterface({ input: this.proc.stdout }).on('line', line => {
      this.inbox.push(JSON.parse(line));
      this.waiters.splice(0).forEach(wake => wake());
    });
  }

  setTools(tools: Tool[]) {
    fs.writeFileSync(this.toolsPath, JSON.stringify(tools));
  }

  sendRaw(msg: unknown) {
    this.proc.stdin.write(JSON.stringify(msg) + '\n');
  }

  /** Resolves with the first message matching the predicate, or undefined on timeout. */
  async waitFor(match: (m: Message) => boolean, timeoutMs = 1500): Promise<Message | undefined> {
    const deadline = Date.now() + timeoutMs;
    for (;;) {
      const found = this.inbox.find(match);
      if (found || Date.now() >= deadline) return found;
      await new Promise<void>(resolve => {
        const timer = setTimeout(resolve, deadline - Date.now());
        this.waiters.push(() => {
          clearTimeout(timer);
          resolve();
        });
      });
    }
  }

  request(method: string, params?: unknown): Promise<Message | undefined> {
    const id = this.nextId++;
    this.sendRaw({ jsonrpc: '2.0', id, method, params });
    return this.waitFor(m => m.id === id && !m.method);
  }

  async listTools(): Promise<string[]> {
    const response = await this.request('tools/list');
    return response?.result.tools.map((t: Tool) => t.name) ?? [];
  }

  call(name: string, args: unknown = {}) {
    return this.request('tools/call', { name, arguments: args });
  }

  /**
   * Everything that reached the downstream server. A ping round trip first makes
   * sure all earlier input has been processed.
   */
  async forwarded(): Promise<string> {
    await this.request('ping');
    return fs.readFileSync(this.logPath, 'utf-8');
  }

  async close() {
    // A process ended by a signal keeps exitCode null, so check both.
    if (this.proc.exitCode !== null || this.proc.signalCode !== null) return;
    const exited = new Promise(resolve => this.proc.once('exit', resolve));
    this.proc.stdin.end();
    this.proc.kill();
    await exited;
  }
}
