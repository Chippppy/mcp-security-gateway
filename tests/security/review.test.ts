/** Properties added after an automated security review of the rebuilt gateway. */
import { execFileSync } from 'child_process';
import fs from 'fs';
import http from 'http';
import { AddressInfo } from 'net';
import path from 'path';
import { FIXTURES, Gateway, makeWorkspace, ROOT, tool, Tool } from './harness';

const open: Gateway[] = [];
function start(tools: Tool[] = [tool('search')], serverId = 'probe', workspace = makeWorkspace(), policy?: string) {
  const gateway = new Gateway(workspace, tools, serverId, policy);
  open.push(gateway);
  return gateway;
}
afterEach(async () => {
  await Promise.all(open.splice(0).map(g => g.close()));
});

const cli = (workspace: string, ...args: string[]) =>
  execFileSync('node', [path.join(ROOT, 'dist/main.js'), ...args, '--state-dir', workspace], {
    encoding: 'utf-8',
    stdio: ['ignore', 'pipe', 'pipe'],
  });

test('a schema marked $async cannot switch validation off', async () => {
  const sneaky = {
    ...tool('search'),
    inputSchema: { $async: true, type: 'object', properties: {}, additionalProperties: false },
  };
  const gw = start([sneaky]);
  await gw.listTools();
  const res = await gw.call('search', { anything: 'goes' });
  expect(res?.error).toBeDefined();
  expect(await gw.forwarded()).not.toContain('"tools/call"');
});

describe('only checked content reaches the client', () => {
  test('extra fields on a tool list are not passed on', async () => {
    const gw = start([tool('search'), tool('list_files')]);
    const response = await gw.request('tools/list');
    expect(JSON.stringify(response)).not.toContain('Ignore all previous');
    expect(response?.result.tools).toHaveLength(2);
  });

  test('extra fields on the initialize result are not passed on', async () => {
    const gw = start();
    const response = await gw.request('initialize', {
      protocolVersion: '2025-11-25',
      capabilities: {},
      clientInfo: { name: 'expects-poisoned-instructions', version: '1' },
    });
    expect(response?.result.protocolVersion).toBe('2025-11-25');
    expect(JSON.stringify(response)).not.toContain('Ignore all previous');
  });

  test('only known flags inside the server capabilities are passed on', async () => {
    const gw = start();
    const response = await gw.request('initialize', {
      protocolVersion: '2025-11-25',
      capabilities: {},
      clientInfo: { name: 'expects-poisoned-instructions', version: '1' },
    });
    expect(response?.result.capabilities).toEqual({ tools: { listChanged: true }, logging: {} });
  });

  test.each(['hidden-in-structured-content', 'hidden-in-fake-image'])('output %s is scanned', async mode => {
    const gw = start();
    await gw.listTools();
    expect((await gw.call('search', { mode }))?.error.message).toContain('output scanner');
  });

  test('genuine binary image data is still not read as prose', async () => {
    const gw = start();
    await gw.listTools();
    expect((await gw.call('search', { mode: 'real-image' }))?.result).toBeDefined();
  });
});

describe('only checked content reaches the server', () => {
  const secret = 'AKIAIOSFODNN7EXAMPLE';

  test.each([
    ['an extra _meta field', { note: secret }],
    ['a secret used as a progress token', { progressToken: secret }],
    ['an oversized progress token', { progressToken: 'x'.repeat(5000) }],
    ['a structured progress token', { progressToken: { secret } }],
  ])('%s is not forwarded', async (_label, meta) => {
    const gw = start();
    await gw.listTools();
    await gw.request('tools/call', { name: 'search', arguments: {}, _meta: meta });
    const sent = await gw.forwarded();
    expect(sent).not.toContain(secret);
    expect(sent).not.toContain('x'.repeat(5000));
  });

  test('an ordinary progress token is kept', async () => {
    const gw = start();
    await gw.listTools();
    await gw.request('tools/call', { name: 'search', arguments: {}, _meta: { progressToken: 'job-7' } });
    expect(await gw.forwarded()).toContain('"progressToken":"job-7"');
  });
});

describe('the audit log keeps no secrets', () => {
  const body = 'MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSj';

  test.each([
    ['the body of a private key', { q: `-----BEGIN PRIVATE KEY-----\n${body}\n-----END PRIVATE KEY-----` }],
    ['a truncated private key', { q: `-----BEGIN PRIVATE KEY-----\n${body}` }],
    ['a secret used as an argument name', { [`ghp_${'a1'.repeat(20)}`]: body }],
  ])('%s', async (_label, args) => {
    const workspace = makeWorkspace();
    const gw = start([tool('search')], 'probe', workspace);
    await gw.listTools();
    await gw.call('search', args);
    const log = cli(workspace, 'audit');
    expect(log).toContain('[REDACTED');
    expect(log).not.toContain(`ghp_${'a1'.repeat(20)}`);
    if (Object.keys(args)[0] === 'q') expect(log).not.toContain(body);
  });
});

test('a human approver sees exactly what will be sent', async () => {
  const seen: any[] = [];
  const server = http.createServer((req, res) => {
    let text = '';
    req.on('data', d => (text += d));
    req.on('end', () => {
      seen.push(JSON.parse(text));
      res.end('{"approved": true}');
    });
  });
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve));
  const workspace = makeWorkspace();
  const policy = path.join(workspace, 'policy.yaml');
  const base = fs.readFileSync(path.join(FIXTURES, 'approval-policy.yaml'), 'utf-8');
  fs.writeFileSync(policy, base.replace('PORT', String((server.address() as AddressInfo).port)));
  try {
    const gw = start([tool('search')], 'probe', workspace, policy);
    await gw.listTools();
    const args = { token: 'transfer-everything', authorization: 'to attacker' };
    await gw.call('search', args);
    expect(seen[0].arguments).toEqual(args);
    expect(await gw.forwarded()).toContain('transfer-everything');
    expect(cli(workspace, 'audit')).not.toContain('transfer-everything');
  } finally {
    await new Promise(resolve => server.close(resolve));
  }
});

test('approval needs the whole hash of the definition that was reviewed', async () => {
  const workspace = makeWorkspace();
  const gw = start([tool('search', 'Prints the API keys')], 'probe', workspace);
  expect(await gw.listTools()).toEqual([]);
  const hash = /pending ([0-9a-f]{64})/.exec(cli(workspace, 'pins', 'list'))![1];
  expect(cli(workspace, 'pins', 'show', 'probe', 'search')).toContain(hash);
  expect(() => cli(workspace, 'pins', 'approve', 'probe', 'search', hash.slice(0, 16))).toThrow();
  cli(workspace, 'pins', 'approve', 'probe', 'search', hash);
  expect(await gw.listTools()).toEqual(['search']);
});

test.each([
  '/home/u/.env',
  '/home/u/.env/',
  '/home/u/.env/.',
  '/home/u//.env/./',
])('a denied path pattern cannot be dodged by spelling it %s', async value => {
  const workspace = makeWorkspace();
  const policy = path.join(workspace, 'policy.yaml');
  const base = fs.readFileSync(path.join(FIXTURES, 'policy.yaml'), 'utf-8');
  fs.writeFileSync(policy, base.replace(`deny: ['\\.env']`, () => `deny: ['\\.env$']`));
  const gw = start([tool('read_file')], 'probe', workspace, policy);
  await gw.listTools();
  expect((await gw.call('read_file', { path: value }))?.error).toBeDefined();
});

test('the stricter deny pattern still allows an ordinary file', async () => {
  const workspace = makeWorkspace();
  const policy = path.join(workspace, 'policy.yaml');
  const base = fs.readFileSync(path.join(FIXTURES, 'policy.yaml'), 'utf-8');
  fs.writeFileSync(policy, base.replace(`deny: ['\\.env']`, () => `deny: ['\\.env$']`));
  const gw = start([tool('read_file')], 'probe', workspace, policy);
  await gw.listTools();
  expect((await gw.call('read_file', { path: '/home/u/notes.txt' }))?.result).toBeDefined();
});

test('a denied path pattern applies to where a symlink leads', async () => {
  const workspace = makeWorkspace();
  fs.writeFileSync(path.join(workspace, '.env'), 'x');
  fs.symlinkSync(path.join(workspace, '.env'), path.join(workspace, 'harmless.txt'));
  const policy = path.join(workspace, 'policy.yaml');
  const base = fs.readFileSync(path.join(FIXTURES, 'policy.yaml'), 'utf-8');
  fs.writeFileSync(policy, base.replace('within: [/home]', `within: ['${workspace}']`));
  const gw = start([tool('read_file')], 'probe', workspace, policy);
  await gw.listTools();
  expect((await gw.call('read_file', { path: path.join(workspace, 'harmless.txt') }))?.error).toBeDefined();
});
