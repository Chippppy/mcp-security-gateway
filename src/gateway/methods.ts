import { ServerPolicy } from '../config/policy';

/** Why a client request is not permitted, or undefined if it may proceed. */
export function clientRequestProblem(policy: ServerPolicy, method: string): string | undefined {
  switch (method) {
    case 'initialize':
    case 'ping':
    case 'tools/list':
    case 'tools/call':
    case 'logging/setLevel':
      return undefined;
    case 'resources/list':
    case 'resources/templates/list':
    case 'resources/read':
    case 'resources/subscribe':
    case 'resources/unsubscribe':
      return policy.resources ? undefined : 'resources are disabled by policy';
    case 'prompts/list':
    case 'prompts/get':
      return policy.prompts ? undefined : 'prompts are disabled by policy';
    case 'completion/complete':
      return policy.resources || policy.prompts ? undefined : 'completion is disabled by policy';
    default:
      return 'method is not supported by the gateway';
  }
}

export const CLIENT_NOTIFICATIONS = new Set([
  'notifications/initialized',
  'notifications/cancelled',
  'notifications/progress',
  'notifications/roots/list_changed',
]);

export function serverNotificationAllowed(policy: ServerPolicy, method: string): boolean {
  switch (method) {
    case 'notifications/cancelled':
    case 'notifications/progress':
    case 'notifications/message':
    case 'notifications/tools/list_changed':
      return true;
    case 'notifications/resources/list_changed':
    case 'notifications/resources/updated':
      return policy.resources;
    case 'notifications/prompts/list_changed':
      return policy.prompts;
    default:
      return false;
  }
}

type Capabilities = Record<string, unknown>;

const pick = (source: unknown, keys: string[]): Capabilities =>
  Object.fromEntries(Object.entries((source ?? {}) as Capabilities).filter(([k]) => keys.includes(k)));

/** Hides client features that the server is not allowed to use. */
export function clientCapabilities(policy: ServerPolicy, offered: unknown): Capabilities {
  const allowed = new Set<string>(policy.serverRequests);
  return pick(offered, [
    ...(allowed.has('roots/list') ? ['roots'] : []),
    ...(allowed.has('sampling/createMessage') ? ['sampling'] : []),
    ...(allowed.has('elicitation/create') ? ['elicitation'] : []),
  ]);
}

/** The settings MCP defines inside each server capability. All are true or false. */
const SERVER_FLAGS: Record<string, string[]> = {
  tools: ['listChanged'],
  resources: ['subscribe', 'listChanged'],
  prompts: ['listChanged'],
  logging: [],
  completions: [],
};

const knownFlags = (name: string, settings: unknown): Capabilities =>
  Object.fromEntries(
    Object.entries(pick(settings, SERVER_FLAGS[name])).filter(([, value]) => typeof value === 'boolean'),
  );

/**
 * Hides server features that the client is not allowed to use. Rebuilt from known flags,
 * so a server cannot use this object to carry text past the scanner.
 */
export function serverCapabilities(policy: ServerPolicy, offered: unknown): Capabilities {
  const visible = pick(offered, [
    'tools',
    'logging',
    ...(policy.resources ? ['resources'] : []),
    ...(policy.prompts ? ['prompts'] : []),
    ...(policy.resources || policy.prompts ? ['completions'] : []),
  ]);
  return Object.fromEntries(Object.entries(visible).map(([name, settings]) => [name, knownFlags(name, settings)]));
}
