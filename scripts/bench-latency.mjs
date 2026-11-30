// Times tool calls made directly to the demo server and through the gateway, and
// writes docs/results/latency.json. Run with: npm run bench:latency
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';

const root = path.join(import.meta.dirname, '..');
const CALLS = 2000;
const WARMUP = 200;
const ROUNDS = 5;
const server = path.join(root, 'examples/demo-server.mjs');
const state = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-gateway-bench-'));

// The example policy, minus rate limits so that thousands of calls can run.
const policy = path.join(state, 'policy.yaml');
fs.writeFileSync(
  policy,
  `version: 1
servers:
  bench:
    tools: { allow: [read_file, list_files] }
    rules:
      read_file:
        args:
          path: { type: path, within: [/srv/demo], maxLength: 200, deny: ['\\.env($|\\.)'] }
`,
);

const targets = {
  direct: [server],
  gateway: [path.join(root, 'dist/main.js'), 'run', '--policy', policy, '--server', 'bench', '--state-dir', state,
    '--', process.execPath, server],
};

async function measure(args) {
  const client = new Client({ name: 'bench', version: '1' });
  await client.connect(new StdioClientTransport({ command: process.execPath, args, stderr: 'inherit' }));
  await client.listTools();
  const times = [];
  for (let i = 0; i < WARMUP + CALLS; i++) {
    const start = process.hrtime.bigint();
    await client.callTool({ name: 'read_file', arguments: { path: '/srv/demo/README.md' } });
    if (i >= WARMUP) times.push(Number(process.hrtime.bigint() - start) / 1e6);
  }
  await client.close();
  times.sort((a, b) => a - b);
  const at = q => Number(times[Math.min(times.length - 1, Math.floor(q * times.length))].toFixed(3));
  return { p50: at(0.5), p95: at(0.95), p99: at(0.99) };
}

const rounds = [];
for (let round = 0; round < ROUNDS; round++) {
  // Alternate the order so that drift over time does not favour either side.
  const order = round % 2 ? ['gateway', 'direct'] : ['direct', 'gateway'];
  const result = {};
  for (const name of order) result[name] = await measure(targets[name]);
  rounds.push(result);
  console.log(`round ${round + 1}:`, JSON.stringify(result));
}

const median = values => [...values].sort((a, b) => a - b)[Math.floor(values.length / 2)];
const summary = {};
for (const q of ['p50', 'p95', 'p99']) {
  const direct = median(rounds.map(r => r.direct[q]));
  const gateway = median(rounds.map(r => r.gateway[q]));
  summary[q] = { directMs: direct, gatewayMs: gateway, addedMs: Number((gateway - direct).toFixed(3)) };
}

const report = {
  command: 'npm run bench:latency',
  measuredAt: new Date().toISOString(),
  environment: {
    node: process.version,
    platform: `${os.platform()} ${os.release()}`,
    cpu: os.cpus()[0].model,
  },
  method: `${ROUNDS} rounds of ${CALLS} sequential calls after ${WARMUP} warm-up calls; median across rounds`,
  summary,
  rounds,
};
fs.mkdirSync(path.join(root, 'docs/results'), { recursive: true });
fs.writeFileSync(path.join(root, 'docs/results/latency.json'), JSON.stringify(report, null, 2) + '\n');
console.log(summary);
fs.rmSync(state, { recursive: true, force: true });
