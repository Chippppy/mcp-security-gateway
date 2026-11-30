import fs from 'fs';
import yaml from 'js-yaml';
import { z } from 'zod';

// Every object is strict: a misspelt key is an error, never a silently skipped rule.

const regex = z.string().transform((source, ctx) => {
  try {
    return new RegExp(source, 'i');
  } catch {
    ctx.addIssue({ code: z.ZodIssueCode.custom, message: `invalid regular expression: ${source}` });
    return z.NEVER;
  }
});

const rate = z.object({ windowSeconds: z.number().positive(), max: z.number().int().positive() }).strict();

const argRule = z
  .object({
    type: z.enum(['string', 'path', 'number', 'boolean', 'any']).default('string'),
    multiple: z.boolean().default(false),
    within: z.array(z.string().startsWith('/')).nonempty().optional(),
    maxLength: z.number().int().positive().optional(),
    deny: z.array(regex).default([]),
  })
  .strict()
  .refine(r => (r.type === 'path') === (r.within !== undefined), {
    message: '"within" is required for type "path" and not allowed for other types',
  });

const toolRule = z
  .object({
    approval: z.boolean().default(false),
    rate: rate.optional(),
    allowExtraArgs: z.boolean().default(false),
    args: z.record(argRule).optional(),
  })
  .strict();

const action = z.enum(['block', 'flag', 'off']);

export const SERVER_REQUESTS = ['ping', 'roots/list', 'sampling/createMessage', 'elicitation/create'] as const;

const server = z
  .object({
    env: z.array(z.string()).default([]),
    tools: z
      .object({ allow: z.array(z.string()), deny: z.array(z.string()).default([]) })
      .strict(),
    pinning: z.enum(['first-use', 'manual', 'off']).default('first-use'),
    scanner: z
      .object({ descriptions: action.default('block'), outputs: action.default('block') })
      .strict()
      .default({}),
    resources: z.boolean().default(false),
    prompts: z.boolean().default(false),
    serverRequests: z.array(z.enum(SERVER_REQUESTS)).default(['ping', 'roots/list']),
    allowSharedToolNames: z.array(z.string()).default([]),
    blockSecretsInArguments: z.boolean().default(true),
    denyInArguments: z.array(regex).default([]),
    maxArgumentBytes: z.number().int().positive().default(65536),
    rate: rate.optional(),
    rules: z.record(toolRule).default({}),
  })
  .strict();

const approval = z
  .object({
    method: z.enum(['deny', 'tty', 'webhook']).default('deny'),
    url: z.string().url().optional(),
    timeoutSeconds: z.number().positive().default(60),
  })
  .strict()
  .refine(a => a.method !== 'webhook' || a.url !== undefined, { message: 'webhook approval needs a url' });

const policy = z
  .object({
    version: z.literal(1),
    redactKeys: z.array(z.string()).default(['password', 'token', 'secret', 'api_key', 'authorization']),
    approval: approval.default({}),
    servers: z.record(server),
  })
  .strict();

export type Policy = z.infer<typeof policy>;
export type ServerPolicy = z.infer<typeof server>;
export type ToolRule = z.infer<typeof toolRule>;
export type ArgRule = z.infer<typeof argRule>;
export type Rate = z.infer<typeof rate>;

export function parsePolicy(data: unknown): Policy {
  const parsed = policy.safeParse(data);
  if (!parsed.success) {
    const issues = parsed.error.issues.map(i => `  ${i.path.join('.') || '(root)'}: ${i.message}`);
    throw new Error(`Invalid policy:\n${issues.join('\n')}`);
  }
  return parsed.data;
}

export function loadPolicy(filePath: string): Policy {
  return parsePolicy(yaml.load(fs.readFileSync(filePath, 'utf-8')));
}
