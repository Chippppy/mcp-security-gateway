import { execFileSync } from 'child_process';
import path from 'path';

test('the demo passes against the real SDK client and threat server', () => {
  const root = path.resolve(__dirname, '../..');
  const output = execFileSync('node', [path.join(root, 'examples/demo.mjs')], { encoding: 'utf-8', timeout: 30000 });
  expect(output).toContain('All checks passed.');
}, 40000);
