import { ArgRule, ServerPolicy } from '../config/policy';
import { strings } from '../util/walk';
import { checkPath, pathForms } from './paths';
import { containsSecret } from './secrets';

function checkValue(name: string, value: unknown, rule: ArgRule, resolveSymlinks: boolean): string | undefined {
  const expected = rule.type === 'path' ? 'string' : rule.type;
  if (expected !== 'any' && typeof value !== expected) return `argument "${name}" must be a ${expected}`;
  for (const text of strings(value)) {
    if (rule.maxLength !== undefined && text.length > rule.maxLength) {
      return `argument "${name}" exceeds the maximum length`;
    }
    if (rule.deny.some(p => p.test(text))) return `argument "${name}" matches a denied pattern`;
  }
  if (rule.type === 'path') {
    const problem = checkPath(value as string, rule.within!, resolveSymlinks);
    if (problem) return `argument "${name}" ${problem}`;
    // "dir/.env/." and a symlink to ".env" name the same file as ".env".
    const forms = pathForms(value as string, resolveSymlinks);
    if (rule.deny.some(p => forms.some(f => p.test(f)))) return `argument "${name}" matches a denied pattern`;
  }
  return undefined;
}

/** Returns why the arguments break policy, or undefined if they are acceptable. */
export function checkArguments(
  policy: ServerPolicy,
  tool: string,
  args: Record<string, unknown>,
  resolveSymlinks: boolean,
): string | undefined {
  if (Buffer.byteLength(JSON.stringify(args)) > policy.maxArgumentBytes) return 'arguments are too large';

  for (const text of strings(args)) {
    if (policy.blockSecretsInArguments && containsSecret(text)) return 'arguments contain what looks like a credential';
    if (policy.denyInArguments.some(p => p.test(text))) return 'arguments match a denied pattern';
  }

  const rule = Object.hasOwn(policy.rules, tool) ? policy.rules[tool] : undefined;
  if (!rule?.args) return undefined;

  for (const [name, value] of Object.entries(args)) {
    if (!Object.hasOwn(rule.args, name)) {
      if (rule.allowExtraArgs) continue;
      return `argument "${name}" is not listed in the policy`;
    }
    const argRule = rule.args[name];
    if (argRule.multiple && !Array.isArray(value)) return `argument "${name}" must be a list`;
    for (const item of argRule.multiple ? (value as unknown[]) : [value]) {
      const problem = checkValue(name, item, argRule, resolveSymlinks);
      if (problem) return problem;
    }
  }
  return undefined;
}
