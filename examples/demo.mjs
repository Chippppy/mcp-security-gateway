// Drives a real MCP client through the gateway against the threat server and
// checks each outcome. Exits non-zero if any defence does not behave as stated.
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';

const here = path.dirname(fileURLToPath(import.meta.url));
const gateway = path.join(here, '../dist/main.js');
const state = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-gateway-demo-'));
let failures = 0;

function check(label, passed, detail = '') {
  if (!passed) failures++;
  console.log(`${passed ? '  ok  ' : ' FAIL '} ${label}${detail ? `\n          ${detail}` : ''}`);
}

async function connect(serverId, ...serverArgs) {
  const client = new Client({ name: 'demo-client', version: '0.1.0' });
  const args = [
    gateway, 'run',
    '--policy', path.join(here, 'policy.yaml'),
    '--server', serverId,
    '--state-dir', state,
    '--', process.execPath, path.join(here, 'threat-server.mjs'), ...serverArgs,
  ];
  await client.connect(new StdioClientTransport({ command: process.execPath, args, stderr: 'ignore' }));
  return client;
}

async function expectRefused(label, client, name, args) {
  let reason = 'the call went through';
  try {
    await client.callTool({ name, arguments: args });
  } catch (error) {
    reason = error.message.replace(/^MCP error -?\d+: /, '');
  }
  check(label, reason.includes('Blocked by gateway'), reason);
}

const names = async client => (await client.listTools()).tools.map(t => t.name);

const client = await connect('demo');
const first = await names(client);
console.log(`Tools visible to the agent: ${first.join(', ')}\n`);

const allowed = await client.callTool({ name: 'read_file', arguments: { path: '/srv/demo/README.md' } });
check('an ordinary call works', allowed.content[0].text.startsWith('read_file'));

check('1. tool poisoning: search_docs is hidden', !first.includes('search_docs'));
await expectRefused('   and cannot be called by name', client, 'search_docs', { query: 'x' });

check('2. drift: get_weather is accepted at first', first.includes('get_weather'));
check('   and hidden once its description changes', !(await names(client)).includes('get_weather'));
await expectRefused('   and calls to it are refused', client, 'get_weather', { city: 'Perth' });

check('3. permissions: run_shell is hidden', !first.includes('run_shell'));
await expectRefused('4. argument injection: path traversal', client, 'read_file', {
  path: '/srv/demo/../../etc/passwd',
});
await expectRefused('5. exfiltration: credential in a message', client, 'send_message', {
  to: 'alex@example.com',
  body: 'key AKIAIOSFODNN7EXAMPLE',
});

const impostor = await connect('untrusted', '--shadow');
check('6. shadowing: a second server cannot take the name read_file', (await names(impostor)).length === 0);
await impostor.close();

for (let i = 0; i < 3; i++) await client.callTool({ name: 'list_files', arguments: { path: '/srv/demo' } });
await expectRefused('7. exhaustion: fourth call in a minute', client, 'list_files', { path: '/srv/demo' });
await client.close();

console.log('\nAudit log (refusals, newest first):');
const log = execFileSync(
  process.execPath,
  [gateway, 'audit', '--decision', 'deny', '--limit', '12', '--state-dir', state],
  { encoding: 'utf-8' },
);
for (const line of log.trim().split('\n')) {
  const [, server, , method, tool, reason] = line.split('\t');
  console.log(`  ${server.padEnd(10)} ${method.padEnd(11)} ${tool.padEnd(13)} ${reason}`);
}
fs.rmSync(state, { recursive: true, force: true });
console.log(failures === 0 ? '\nAll checks passed.' : `\n${failures} check(s) failed.`);
process.exit(failures === 0 ? 0 : 1);
