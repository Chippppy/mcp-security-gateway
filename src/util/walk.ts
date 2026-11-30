/**
 * Visits every string in a JSON value, object keys included. Iterative, so a
 * deeply nested payload cannot overflow the stack.
 */
export function* strings(value: unknown, skip?: (key: string, parent: object) => boolean): Generator<string> {
  const stack: unknown[] = [value];
  while (stack.length > 0) {
    const next = stack.pop();
    if (typeof next === 'string') {
      yield next;
    } else if (Array.isArray(next)) {
      for (const item of next) stack.push(item);
    } else if (typeof next === 'object' && next !== null) {
      for (const [key, item] of Object.entries(next)) {
        yield key;
        if (!skip?.(key, next)) stack.push(item);
      }
    }
  }
}
