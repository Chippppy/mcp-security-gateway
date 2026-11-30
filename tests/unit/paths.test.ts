import fs from 'fs';
import os from 'os';
import path from 'path';
import { checkPath } from '../../src/policy/paths';

const base = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-gw-paths-'));
const root = path.join(base, 'project');
const secret = path.join(base, 'secret');
fs.mkdirSync(root);
fs.mkdirSync(secret);
fs.writeFileSync(path.join(secret, 'key'), 'x');
fs.symlinkSync(secret, path.join(root, 'escape'));
fs.symlinkSync(path.join(base, 'not-yet'), path.join(root, 'dangling'));
afterAll(() => fs.rmSync(base, { recursive: true, force: true }));

test.each([root, `${root}/a/b.txt`, `${root}//a/./b`])('accepts %s', value => {
  expect(checkPath(value, [root], true)).toBeUndefined();
});

test.each([
  ['relative', 'project/a'],
  ['home shorthand', '~/a'],
  ['file URL', `file://${root}/a`],
  ['sibling with a shared prefix', `${root}-other/a`],
  ['dot-dot', `${root}/../secret/key`],
  ['dot-dot that stays inside', `${root}/a/../b`],
  ['NUL byte', `${root}/a\0b`],
  ['symlink leaving the root', `${root}/escape/key`],
  ['new file behind a symlink', `${root}/escape/new`],
  ['dangling symlink', `${root}/dangling`],
])('rejects a %s path', (_label, value) => {
  expect(checkPath(value, [root], true)).toBeDefined();
});

test('symlinks are not resolved for a remote server', () => {
  expect(checkPath(`${root}/escape/key`, [root], false)).toBeUndefined();
});

test('a root of "/" contains everything', () => {
  expect(checkPath('/etc/hosts', ['/'], false)).toBeUndefined();
});
