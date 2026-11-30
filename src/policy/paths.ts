import fs from 'fs';
import path from 'path';

const posix = path.posix;

const contains = (root: string, target: string) => {
  const rel = posix.relative(root, target);
  return rel === '' || (rel !== '..' && !rel.startsWith('../'));
};

const exists = (p: string) => {
  try {
    fs.lstatSync(p);
    return true;
  } catch {
    return false;
  }
};

/** Resolves symlinks in the longest existing prefix. Throws on a dangling link. */
function realPrefix(target: string): string {
  let head = target;
  const tail: string[] = [];
  while (head !== '/' && !exists(head)) {
    tail.unshift(posix.basename(head));
    head = posix.dirname(head);
  }
  return posix.join(fs.realpathSync(head), ...tail);
}

/**
 * Returns why a path is unacceptable, or undefined if it lies inside one of the roots.
 *
 * ".." is rejected rather than normalised: the downstream server receives the original
 * string, and "link/.." can mean something different to the filesystem than to us.
 */
export function checkPath(value: string, roots: string[], resolveSymlinks: boolean): string | undefined {
  if (value.includes('\0')) return 'contains a NUL byte';
  if (!value.startsWith('/')) return 'is not an absolute path';
  if (value.split('/').includes('..')) return 'contains a ".." segment';
  const target = posix.resolve(value);
  if (!roots.some(root => contains(posix.resolve(root), target))) return 'is outside the allowed directories';
  if (!resolveSymlinks) return undefined;
  try {
    const real = realPrefix(target);
    if (!roots.some(root => contains(realPrefix(posix.resolve(root)), real))) {
      return 'resolves outside the allowed directories';
    }
  } catch {
    return 'cannot be resolved safely';
  }
  return undefined;
}

/** Every way of naming an accepted path that a deny pattern should be tested against. */
export function pathForms(value: string, resolveSymlinks: boolean): string[] {
  const normalised = posix.resolve(value);
  return resolveSymlinks ? [value, normalised, realPrefix(normalised)] : [value, normalised];
}
