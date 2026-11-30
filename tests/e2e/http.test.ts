/** Real SDK client over Streamable HTTP, through the gateway, to real servers. */
import { ChildProcess, spawn, spawnSync } from 'child_process';
import fs from 'fs';
import http from 'http';
import os from 'os';
import path from 'path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';

const root = path.resolve(__dirname, '../..');
const processes: ChildProcess[] = [];
const clients: Client[] = [];

function args(extra: string[]) {
  const state = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-gw-http-'));
  return [
    path.join(root, 'dist/main.js'), 'run',
    '--policy', path.join(root, 'examples/policy.yaml'),
    '--server', 'demo',
    '--state-dir', state,
    ...extra,
  ];
}

const demoServer = ['--', 'node', path.join(root, 'examples/demo-server.mjs')];

/** Starts an HTTP gateway on a free port and resolves with its URL. */
function listen(extra: string[], env: Record<string, string> = {}): Promise<URL> {
  const child = spawn('node', args(['--listen', '127.0.0.1:0', ...extra]), { env: { ...process.env, ...env } });
  processes.push(child);
  return new Promise((resolve, reject) => {
    let output = '';
    child.stderr!.on('data', data => {
      output += data;
      const match = /listening on (\S+)/.exec(output);
      if (match) resolve(new URL(`http://${match[1]}`));
    });
    child.on('exit', () => reject(new Error(output)));
  });
}

async function connect(url: URL, headers: Record<string, string> = {}) {
  const client = new Client({ name: 'http-test', version: '1' });
  clients.push(client);
  await client.connect(new StreamableHTTPClientTransport(url, { requestInit: { headers } }));
  return client;
}

function status(url: URL, headers: http.OutgoingHttpHeaders, method = 'POST'): Promise<number> {
  return new Promise((resolve, reject) => {
    const request = http.request(url, { method, headers }, response => {
      response.resume();
      resolve(response.statusCode!);
    });
    request.on('error', reject);
    request.end(method === 'POST' ? JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }) : undefined);
  });
}

afterAll(async () => {
  await Promise.allSettled(clients.map(c => c.close()));
  processes.forEach(p => p.kill('SIGKILL'));
});

async function exercise(client: Client) {
  expect((await client.listTools()).tools.map(t => t.name)).toEqual(['read_file', 'list_files']);
  const result: any = await client.callTool({ name: 'read_file', arguments: { path: '/srv/demo/a' } });
  expect(result.content[0].text).toContain('/srv/demo/a');
  await expect(client.callTool({ name: 'read_file', arguments: { path: '/etc/passwd' } })).rejects.toThrow(
    'outside the allowed directories',
  );
}

test('HTTP client to stdio server', async () => {
  await exercise(await connect(await listen(demoServer)));
});

test('HTTP client to HTTP server', async () => {
  const upstream = await listen(demoServer);
  await exercise(await connect(await listen(['--url', upstream.href])));
});

test('requires the bearer token when one is configured', async () => {
  const url = await listen(['--token-env', 'GATEWAY_TOKEN', ...demoServer], { GATEWAY_TOKEN: 'correct-horse' });
  await expect(connect(url)).rejects.toThrow();
  await expect(connect(url, { authorization: 'Bearer wrong' })).rejects.toThrow();
  await exercise(await connect(url, { authorization: 'Bearer correct-horse' }));
});

test('rejects foreign Host and Origin headers, and requests without a session', async () => {
  const url = await listen(demoServer);
  expect(await status(url, { host: 'attacker.example' })).toBe(403);
  expect(await status(url, { origin: 'http://attacker.example' })).toBe(403);
  expect(await status(url, { 'content-type': 'application/json' })).toBe(400);
  expect(await status(url, {}, 'GET')).toBe(400);
});

test('a server started for a rejected initialize request is stopped again', async () => {
  const marker = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-gw-life-')), 'events');
  const url = await listen(['--', 'node', path.join(root, 'tests/fixtures/lifecycle-server.js'), marker]);
  const initialize = {
    jsonrpc: '2.0',
    id: 1,
    method: 'initialize',
    params: { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'x', version: '1' } },
  };
  // Without the required Accept header the transport rejects the request.
  const response = await fetch(url, {
    method: 'POST',
    headers: { 'content-type': 'application/json', accept: 'application/json' },
    body: JSON.stringify(initialize),
  });
  expect(response.status).toBe(406);
  await new Promise(resolve => setTimeout(resolve, 1000));
  const events = fs.existsSync(marker) ? fs.readFileSync(marker, 'utf-8').trim().split('\n') : [];
  expect(events.filter(e => e === 'end')).toHaveLength(events.filter(e => e === 'start').length);
});

test('refuses to listen on a public address without a token', () => {
  const result = spawnSync('node', args(['--listen', '0.0.0.0:0', ...demoServer]), {
    encoding: 'utf-8',
    timeout: 10000,
  });
  expect(result.status).toBe(1);
  expect(result.stderr).toContain('bearer token is required');
});
