import { ToolSchema } from '@modelcontextprotocol/sdk/types.js';
import { ServerPolicy } from '../config/policy';
import { AuditLogger } from '../audit/logger';
import { compileSchema, SchemaCheck } from '../policy/schema';
import { describe, scanDefinition } from '../scanner/scanner';
import { hashDefinition, PinStore } from './pinStore';

export type CatalogEntry = { ok: true; check: SchemaCheck } | { ok: false; reason: string };

const has = (list: string[], name: string) => list.includes(name);

export function allowedByPolicy(policy: ServerPolicy, tool: string): string | undefined {
  if (has(policy.tools.deny, tool)) return 'denied by policy';
  if (!has(policy.tools.allow, '*') && !has(policy.tools.allow, tool)) return 'not in the allowlist';
  return undefined;
}

/**
 * The tools a session may call: exactly those the server has listed and that passed
 * every check. A call to anything else is refused.
 */
export class Catalog {
  private entries = new Map<string, CatalogEntry>();

  constructor(
    private serverId: string,
    private policy: ServerPolicy,
    private pins: PinStore,
    private audit: AuditLogger,
  ) {}

  get(name: string): CatalogEntry | undefined {
    return this.entries.get(name);
  }

  clear() {
    this.entries.clear();
  }

  /** Evaluates one page of tools/list and returns the definitions the client may see. */
  accept(tools: unknown[], firstPage: boolean): unknown[] {
    if (firstPage) this.clear();
    const visible: unknown[] = [];
    const names = tools.map(t => (t as { name?: unknown })?.name);
    tools.forEach((definition, index) => {
      const name = names[index];
      if (typeof name !== 'string' || !ToolSchema.safeParse(definition).success) {
        this.record('deny', String(name), 'malformed tool definition');
        return;
      }
      const duplicate = names.indexOf(name) !== names.lastIndexOf(name) || this.entries.has(name);
      const entry: CatalogEntry = duplicate
        ? { ok: false, reason: 'tool name is listed more than once' }
        : this.evaluate(name, definition);
      this.entries.set(name, entry);
      if (entry.ok) visible.push(definition);
      else this.record('deny', name, entry.reason);
    });
    return visible;
  }

  private evaluate(name: string, definition: unknown): CatalogEntry {
    const blocked = (reason: string): CatalogEntry => ({ ok: false, reason });

    const denied = allowedByPolicy(this.policy, name);
    if (denied) return blocked(denied);

    let check: SchemaCheck;
    try {
      check = compileSchema((definition as { inputSchema: unknown }).inputSchema);
    } catch {
      return blocked('input schema cannot be compiled');
    }

    const owner = this.pins.ownerElsewhere(this.serverId, name);
    if (owner && !has(this.policy.allowSharedToolNames, name)) {
      return blocked(`name is already used by server "${owner}" (tool shadowing)`);
    }

    const pin = this.pins.get(this.serverId, name);
    const unchanged = pin?.hash === hashDefinition(definition);
    // An explicit approval of this exact definition overrides a scanner finding.
    if (unchanged && pin?.approvedByUser) return { ok: true, check };

    const mode = this.policy.scanner.descriptions;
    const findings = mode === 'off' ? [] : scanDefinition(definition);
    if (findings.length > 0) {
      if (mode === 'block') {
        this.pins.propose(this.serverId, name, definition);
        return blocked(`scanner: ${describe(findings)}`);
      }
      this.record('flag', name, `scanner: ${describe(findings)}`);
    }

    if (this.policy.pinning === 'off') {
      // Still claim the name, so that another server cannot shadow it.
      this.pins.pinFirstUse(this.serverId, name, definition);
      return { ok: true, check };
    }
    if (unchanged) return { ok: true, check };
    if (pin?.hash) {
      this.pins.propose(this.serverId, name, definition);
      return blocked('definition changed since it was approved');
    }
    if (this.policy.pinning === 'manual') {
      this.pins.propose(this.serverId, name, definition);
      return blocked('waiting for approval (mcp-gateway pins list)');
    }
    this.pins.pinFirstUse(this.serverId, name, definition);
    return { ok: true, check };
  }

  private record(decision: 'deny' | 'flag', tool: string, reason: string) {
    this.audit.log({ serverId: this.serverId, method: 'tools/list', tool, decision, reason });
  }
}
