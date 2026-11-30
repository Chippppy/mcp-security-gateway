import { AuditLogger } from '../audit/logger';
import { Policy, ServerPolicy } from '../config/policy';
import { Approver, createApprover } from '../policy/approval';
import { RateLimiter } from '../policy/rateLimiter';
import { PinStore } from '../registry/pinStore';
import { openState } from '../state/db';

/** State shared by every session of one gateway process. */
export interface GatewayContext {
  serverId: string;
  policy: ServerPolicy;
  audit: AuditLogger;
  pins: PinStore;
  limiter: RateLimiter;
  approver: Approver;
}

export function createContext(policy: Policy, serverId: string, stateDir: string): GatewayContext {
  if (!Object.hasOwn(policy.servers, serverId)) {
    throw new Error(`Server "${serverId}" is not defined in the policy`);
  }
  const db = openState(stateDir);
  return {
    serverId,
    policy: policy.servers[serverId],
    audit: new AuditLogger(db, policy.redactKeys),
    pins: new PinStore(db),
    limiter: new RateLimiter(),
    approver: createApprover(policy.approval),
  };
}
