import { RateLimiter } from '../../src/policy/rateLimiter';

const limit = (key: string, max: number) => ({ key, max, windowMs: 1000 });

test('the window slides', () => {
  let now = 0;
  const limiter = new RateLimiter(() => now);
  expect(limiter.take([limit('a', 1)])).toBeUndefined();
  expect(limiter.take([limit('a', 1)])).toBe('a');
  now = 1000;
  expect(limiter.take([limit('a', 1)])).toBeUndefined();
});

test('a refused event uses up no allowance', () => {
  const limiter = new RateLimiter(() => 0);
  limiter.take([limit('tool', 1)]);
  expect(limiter.take([limit('server', 1), limit('tool', 1)])).toBe('tool');
  expect(limiter.take([limit('server', 1)])).toBeUndefined();
});
