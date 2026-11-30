import { PassThrough } from 'stream';
import { printable, Terminal, TtyApprover } from '../../src/policy/approval';

function fakeTerminal() {
  const input = new PassThrough();
  const output = new PassThrough();
  let shown = '';
  output.on('data', d => (shown += d));
  return { terminal: { input, output } as Terminal, input, shown: () => shown };
}

const request = { server: 's', tool: 't', arguments: { path: '/a' } };

test.each([
  ['y', true],
  ['Y', true],
  ['yes please', false],
  ['', false],
])('answer %p approves: %p', async (answer, expected) => {
  const fake = fakeTerminal();
  const result = new TtyApprover(1000, () => fake.terminal).request(request);
  setImmediate(() => fake.input.write(`${answer}\n`));
  expect(await result).toBe(expected);
  expect(fake.shown()).toContain('"/a"');
});

test('denies on timeout, with no terminal, or when arguments are too long to show', async () => {
  expect(await new TtyApprover(10, () => fakeTerminal().terminal).request(request)).toBe(false);
  const noTerminal = () => {
    throw new Error('no tty');
  };
  expect(await new TtyApprover(10, noTerminal).request(request)).toBe(false);
  const long = { ...request, arguments: { body: 'x'.repeat(5000) } };
  expect(await new TtyApprover(10, () => fakeTerminal().terminal).request(long)).toBe(false);
});

test('control and bidirectional characters cannot disguise a prompt', () => {
  expect(printable('a\u001b[2J\u202eb')).toBe('a\\u001b[2J\\u202eb');
});
