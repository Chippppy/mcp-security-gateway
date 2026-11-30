import path from 'path';
import { loadPolicy, parsePolicy } from '../../src/config/policy';
import { checkArguments } from '../../src/policy/arguments';

const server = (extra: object = {}) =>
  parsePolicy({ version: 1, servers: { s: { tools: { allow: ['t'] }, ...extra } } }).servers.s;

describe('policy file', () => {
  test('the example policy is valid', () => {
    expect(() => loadPolicy(path.join(__dirname, '../../examples/policy.yaml'))).not.toThrow();
  });

  test.each([
    ['a misspelt key', { allowlist: ['t'] }],
    ['an invalid regular expression', { denyInArguments: ['('] }],
    ['a path rule without roots', { rules: { t: { args: { p: { type: 'path' } } } } }],
    ['roots on a non-path rule', { rules: { t: { args: { p: { within: ['/x'] } } } } }],
    ['an unknown server request', { serverRequests: ['anything'] }],
  ])('rejects %s', (_label, extra) => {
    expect(() => server(extra)).toThrow('Invalid policy');
  });

  test('requires an allowlist', () => {
    expect(() => parsePolicy({ version: 1, servers: { s: {} } })).toThrow('tools');
  });

  test('defaults are restrictive', () => {
    const s = server();
    expect(s).toMatchObject({ resources: false, prompts: false, pinning: 'first-use' });
    expect(s.scanner).toEqual({ descriptions: 'block', outputs: 'block' });
    expect(s.serverRequests).toEqual(['ping', 'roots/list']);
  });
});

describe('argument rules', () => {
  const policy = server({
    denyInArguments: ['drop table'],
    rules: {
      t: { args: { files: { type: 'path', within: ['/data'], multiple: true }, n: { type: 'number' } } },
      loose: { allowExtraArgs: true, args: { q: { maxLength: 3 } } },
    },
  });
  const check = (args: Record<string, unknown>, tool = 't') => checkArguments(policy, tool, args, false);

  test('checks every item of a list', () => {
    expect(check({ files: ['/data/a', '/data/b'] })).toBeUndefined();
    expect(check({ files: ['/data/a', '/etc/b'] })).toContain('outside');
    expect(check({ files: '/data/a' })).toContain('must be a list');
  });

  test('enforces types', () => {
    expect(check({ n: '1' })).toContain('must be a number');
  });

  test('server-wide patterns reach nested values and keys', () => {
    expect(check({ a: { b: ['DROP TABLE x'] } }, 'other')).toContain('denied pattern');
    expect(check({ a: { 'drop table': 1 } }, 'other')).toContain('denied pattern');
  });

  test('prototype property names are not treated as rules', () => {
    expect(check({ constructor: 'x' })).toContain('not listed');
    expect(check({ q: 'ok', other: 'anything' }, 'loose')).toBeUndefined();
    expect(check({}, 'toString')).toBeUndefined();
  });
});
