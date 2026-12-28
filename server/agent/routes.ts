import type { Hono } from 'hono';
import type {
  AgentHubItemType,
  AgentNodeStatus,
  AgentNodeSummary,
  AgentRuleKind,
  FleetRuleRolloutResult,
} from '../../shared/agent';
import type { DashboardAuth } from '../app-auth';
import type { AuditLogger } from '../audit-log';
import type { CrowdsecDatabase } from '../database';
import type { NotificationSecretStore } from '../notifications/secret-store';
import { agentClient, AgentRequestError } from './client';
import { createAgentEnrollmentStore, VALID_NODE_ID_PATTERN } from './enrollment-store';
import { createAgentNodeStore, type StoredAgentNode } from './store';

// eslint-disable-next-line @typescript-eslint/no-explicit-any
type HonoContext = any;

const VALID_RULE_KINDS = new Set<AgentRuleKind>(['scenario', 'parser', 'postoverflow', 'acquisition']);
const VALID_HUB_TYPES = new Set<AgentHubItemType>(['collections', 'scenarios', 'parsers', 'postoverflows']);
const ENROLL_RATE_WINDOW_MS = 15 * 60_000;
const ENROLL_RATE_MAX_ATTEMPTS = 10;

async function readJsonBody(context: HonoContext): Promise<Record<string, unknown> | null> {
  const body = await context.req.json().catch(() => null);
  return body && typeof body === 'object' && !Array.isArray(body) ? (body as Record<string, unknown>) : null;
}

export function registerAgentRoutes(options: {
  app: Hono;
  basePath: string;
  instances: Array<{ id: string; name: string }>;
  database: CrowdsecDatabase;
  secretStore: NotificationSecretStore;
  auth: DashboardAuth;
  auditLog: AuditLogger;
  ensureCanManageSettings: (context: HonoContext) => Response | null;
}): void {
  const { app, instances, database, secretStore, auth, auditLog, ensureCanManageSettings } = options;
  const root = `${options.basePath}/api/agents`;
  const store = createAgentNodeStore(database, secretStore);
  const enrollmentStore = createAgentEnrollmentStore(database, secretStore);
  const enrollAttempts = new Map<string, number[]>();

  const instanceMap = new Map(instances.map((i) => [i.id, i]));

  function getAllKnownNodes(): Array<{ id: string; name: string; isStandalone: boolean }> {
    const combined: Array<{ id: string; name: string; isStandalone: boolean }> = instances.map((i) => ({
      id: i.id,
      name: i.name,
      isStandalone: false,
    }));
    for (const stored of store.list()) {
      if (!instanceMap.has(stored.instanceId)) {
        combined.push({
          id: stored.instanceId,
          name: stored.displayName || stored.instanceId,
          isStandalone: true,
        });
      }
    }
    return combined;
  }

  function resolveInstanceName(instanceId: string): string {
    return instanceMap.get(instanceId)?.name ?? store.get(instanceId)?.displayName ?? instanceId;
  }

  function extractClientIp(context: HonoContext): string {
    const forwarded = context.req.header('x-forwarded-for');
    if (forwarded) {
      const first = forwarded.split(',')[0]?.trim();
      if (first) return first;
    }
    const realIp = context.req.header('x-real-ip')?.trim();
    if (realIp) return realIp;
    return 'unknown';
  }

  function checkEnrollRateLimit(ip: string): boolean {
    const now = Date.now();
    const recent = (enrollAttempts.get(ip) ?? []).filter((ts) => now - ts < ENROLL_RATE_WINDOW_MS);
    if (recent.length >= ENROLL_RATE_MAX_ATTEMPTS) {
      enrollAttempts.set(ip, recent);
      return false;
    }
    recent.push(now);
    enrollAttempts.set(ip, recent);
    // Keep map bounded
    if (enrollAttempts.size > 500) {
      for (const [key, timestamps] of enrollAttempts.entries()) {
        if (timestamps.every((ts) => now - ts >= ENROLL_RATE_WINDOW_MS)) {
          enrollAttempts.delete(key);
        }
      }
    }
    return true;
  }

  function requireNode(context: HonoContext): { node: StoredAgentNode } | { response: Response } {
    const instanceId = String(context.req.param('instanceId') ?? '');
    const node = store.get(instanceId);
    if (!instanceMap.has(instanceId) && !node) {
      return { response: context.json({ error: `Unknown instance "${instanceId}"` }, 404) };
    }
    if (!node || !node.enabled) {
      return { response: context.json({ error: `No enabled node agent configured for "${instanceId}"` }, 404) };
    }
    return { node };
  }

  function handleError(context: HonoContext, error: unknown): Response {
    if (error instanceof AgentRequestError) {
      return context.json(
        { error: error.message, ...(error.detail ? { detail: error.detail } : {}) },
        error.status >= 400 && error.status <= 599 ? error.status : 502,
      );
    }
    return context.json(
      { error: error instanceof Error ? error.message : 'Agent request failed' },
      500,
    );
  }

  // List all CrowdSec instances + standalone enrolled nodes (never returns token)
  app.get(root, auth.ensureAuth, (context) => {
    const denied = ensureCanManageSettings(context);
    if (denied) return denied;
    const saved = new Map(store.list().map((n) => [n.instanceId, n]));
    const nodes: AgentNodeSummary[] = getAllKnownNodes().map((inst) => {
      const entry = saved.get(inst.id);
      return {
        instanceId: inst.id,
        instanceName: inst.name,
        url: entry?.url ?? '',
        enabled: entry?.enabled ?? false,
        hasToken: Boolean(entry?.token),
        ...(inst.isStandalone ? { isStandalone: true } : {}),
      };
    });
    return context.json({ nodes });
  });

  // --- Auto-Enrollment endpoints (registered before /:instanceId) ---

  // Get current enrollment token status (never exposes plaintext token)
  app.get(`${root}/enroll/token`, auth.ensureAuth, (context) => {
    const denied = ensureCanManageSettings(context);
    if (denied) return denied;
    return context.json(enrollmentStore.getTokenStatus());
  });

  // Generate a new short-lived enrollment token (admin-only)
  app.post(`${root}/enroll/token`, auth.ensureAuth, async (context) => {
    const denied = ensureCanManageSettings(context);
    if (denied) return denied;
    const body = await readJsonBody(context);
    const ttlMinutes = typeof body?.ttlMinutes === 'number' ? body.ttlMinutes : undefined;
    const created = enrollmentStore.createToken(ttlMinutes);
    auditLog.record(context, {
      action: 'agent.enroll-token-create',
      outcome: 'success',
      expires_at: created.expiresAt,
    });
    return context.json(created);
  });

  // Revoke active enrollment token (admin-only)
  app.delete(`${root}/enroll/token`, auth.ensureAuth, (context) => {
    const denied = ensureCanManageSettings(context);
    if (denied) return denied;
    const revoked = enrollmentStore.revokeToken();
    if (revoked) {
      auditLog.record(context, {
        action: 'agent.enroll-token-revoke',
        outcome: 'success',
      });
    }
    return context.json({ ok: true, revoked });
  });

  // Agent self-enrollment submission (authenticated via short-lived enrollment Bearer token)
  app.post(`${root}/enroll`, async (context) => {
    const clientIp = extractClientIp(context);
    if (!checkEnrollRateLimit(clientIp)) {
      return context.json({ error: 'Too many enrollment attempts, please try again later' }, 429);
    }
    const authHeader = context.req.header('authorization') ?? '';
    const match = /^Bearer\s+(.+)$/i.exec(authHeader.trim());
    const providedToken = match?.[1]?.trim() ?? '';
    if (!enrollmentStore.verifyToken(providedToken)) {
      auditLog.record(context, {
        action: 'agent.enroll-submit',
        outcome: 'failure',
        reason: 'invalid_or_expired_token',
        remote_ip: clientIp,
      });
      return context.json({ error: 'Invalid or expired enrollment token' }, 401);
    }

    const body = await readJsonBody(context);
    if (!body) {
      return context.json({ error: 'Invalid JSON body' }, 400);
    }
    try {
      const pending = enrollmentStore.submit({
        hostname: String(body.hostname ?? ''),
        agentUrl: String(body.agentUrl ?? ''),
        agentToken: String(body.agentToken ?? ''),
        remoteIp: typeof body.remoteIp === 'string' && body.remoteIp.trim() ? body.remoteIp : clientIp,
        os: typeof body.os === 'string' ? body.os : undefined,
        arch: typeof body.arch === 'string' ? body.arch : undefined,
        crowdsecVersion: typeof body.crowdsecVersion === 'string' ? body.crowdsecVersion : undefined,
        agentVersion: typeof body.agentVersion === 'string' ? body.agentVersion : undefined,
        lapiUrl: typeof body.lapiUrl === 'string' ? body.lapiUrl : undefined,
      });
      auditLog.record(context, {
        action: 'agent.enroll-submit',
        outcome: 'success',
        enrollment_id: pending.id,
        hostname: pending.hostname,
        agent_url: pending.agentUrl,
      });
      return context.json({ ok: true, status: 'pending_approval', enrollment: pending }, 202);
    } catch (error) {
      return context.json(
        { error: error instanceof Error ? error.message : 'Invalid enrollment payload' },
        400,
      );
    }
  });

  // List pending node enrollment requests (admin-only, never returns agentToken)
  app.get(`${root}/enroll/pending`, auth.ensureAuth, (context) => {
    const denied = ensureCanManageSettings(context);
    if (denied) return denied;
    return context.json({ pending: enrollmentStore.listPending() });
  });

  // Approve a pending enrollment request and register it as a Fleet node (admin-only)
  app.post(`${root}/enroll/pending/:id/approve`, auth.ensureAuth, async (context) => {
    const denied = ensureCanManageSettings(context);
    if (denied) return denied;
    const id = String(context.req.param('id') ?? '');
    const pending = enrollmentStore.getPending(id);
    if (!pending) {
      return context.json({ error: 'Pending enrollment not found' }, 404);
    }

    const body = (await readJsonBody(context)) ?? {};
    const targetId = typeof body.instanceId === 'string' && body.instanceId.trim()
      ? body.instanceId.trim()
      : pending.suggestedId;
    if (!VALID_NODE_ID_PATTERN.test(targetId)) {
      return context.json(
        { error: 'Invalid instanceId (must match lowercase alphanumeric, dash or underscore, max 63 chars)' },
        400,
      );
    }
    const displayName = typeof body.displayName === 'string' && body.displayName.trim()
      ? body.displayName.trim().slice(0, 128)
      : pending.hostname;

    try {
      const saved = store.upsert({
        instanceId: targetId,
        displayName: instanceMap.has(targetId) ? undefined : displayName,
        url: pending.agentUrl,
        token: pending.agentToken,
        enabled: true,
      });
      enrollmentStore.removePending(id);
      auditLog.record(context, {
        action: 'agent.enroll-approve',
        outcome: 'success',
        enrollment_id: id,
        instance_id: saved.instanceId,
        hostname: pending.hostname,
        url: saved.url,
      });
      return context.json({
        ok: true,
        node: {
          instanceId: saved.instanceId,
          instanceName: resolveInstanceName(saved.instanceId),
          url: saved.url,
          enabled: saved.enabled,
          hasToken: Boolean(saved.token),
          ...(!instanceMap.has(saved.instanceId) ? { isStandalone: true } : {}),
        },
      });
    } catch (error) {
      return context.json(
        { error: error instanceof Error ? error.message : 'Approval failed' },
        400,
      );
    }
  });

  // Reject and discard a pending enrollment request (admin-only)
  app.post(`${root}/enroll/pending/:id/reject`, auth.ensureAuth, (context) => {
    const denied = ensureCanManageSettings(context);
    if (denied) return denied;
    const id = String(context.req.param('id') ?? '');
    const pending = enrollmentStore.getPending(id);
    if (!pending) {
      return context.json({ error: 'Pending enrollment not found' }, 404);
    }
    enrollmentStore.removePending(id);
    auditLog.record(context, {
      action: 'agent.enroll-reject',
      outcome: 'success',
      enrollment_id: id,
      hostname: pending.hostname,
      agent_url: pending.agentUrl,
    });
    return context.json({ ok: true });
  });

  // Configure / update a node agent for an instance or standalone node
  app.put(`${root}/:instanceId`, auth.ensureAuth, async (context) => {
    const denied = ensureCanManageSettings(context);
    if (denied) return denied;
    const instanceId = String(context.req.param('instanceId') ?? '');
    if (!instanceMap.has(instanceId) && !store.get(instanceId)) {
      return context.json({ error: `Unknown instance "${instanceId}"` }, 404);
    }
    const body = await readJsonBody(context);
    if (!body || typeof body.url !== 'string') {
      return context.json({ error: 'url is required' }, 400);
    }
    try {
      const saved = store.upsert({
        instanceId,
        displayName: typeof body.displayName === 'string' ? body.displayName : undefined,
        url: body.url,
        token: typeof body.token === 'string' ? body.token : undefined,
        enabled: typeof body.enabled === 'boolean' ? body.enabled : true,
      });
      auditLog.record(context, {
        action: 'agent.node-configure',
        outcome: 'success',
        instance_id: instanceId,
        url: saved.url,
        enabled: saved.enabled,
      });
      return context.json({
        node: {
          instanceId: saved.instanceId,
          instanceName: resolveInstanceName(instanceId),
          url: saved.url,
          enabled: saved.enabled,
          hasToken: Boolean(saved.token),
          ...(!instanceMap.has(instanceId) ? { isStandalone: true } : {}),
        },
      });
    } catch (error) {
      return context.json({ error: error instanceof Error ? error.message : 'Invalid node config' }, 400);
    }
  });

  app.delete(`${root}/:instanceId`, auth.ensureAuth, (context) => {
    const denied = ensureCanManageSettings(context);
    if (denied) return denied;
    const instanceId = String(context.req.param('instanceId') ?? '');
    const removed = store.remove(instanceId);
    if (removed) {
      auditLog.record(context, {
        action: 'agent.node-remove',
        outcome: 'success',
        instance_id: instanceId,
      });
    }
    return context.json({ ok: true, removed });
  });

  // Live Fleet Status across all configured instances + standalone nodes
  app.get(`${root}/fleet/status`, auth.ensureAuth, async (context) => {
    const denied = ensureCanManageSettings(context);
    if (denied) return denied;
    const saved = new Map(store.list().map((n) => [n.instanceId, n]));
    const results: AgentNodeStatus[] = await Promise.all(
      getAllKnownNodes().map(async (inst): Promise<AgentNodeStatus> => {
        const node = saved.get(inst.id);
        if (!node) {
          return {
            instanceId: inst.id,
            instanceName: inst.name,
            configured: false,
            enabled: false,
            online: false,
          };
        }
        if (!node.enabled) {
          return {
            instanceId: inst.id,
            instanceName: inst.name,
            configured: true,
            enabled: false,
            online: false,
          };
        }
        const started = Date.now();
        try {
          const data = await agentClient.getStatus(node);
          return {
            instanceId: inst.id,
            instanceName: inst.name,
            configured: true,
            enabled: true,
            online: true,
            latencyMs: Date.now() - started,
            ...(data as Partial<AgentNodeStatus>),
          };
        } catch (error) {
          return {
            instanceId: inst.id,
            instanceName: inst.name,
            configured: true,
            enabled: true,
            online: false,
            latencyMs: Date.now() - started,
            error: error instanceof Error ? error.message : 'Unreachable',
          };
        }
      }),
    );
    return context.json({ nodes: results });
  });

  // 1-Click Fleet Rule Rollout across multiple / all enabled nodes
  app.post(`${root}/fleet/rules`, auth.ensureAuth, async (context) => {
    const denied = ensureCanManageSettings(context);
    if (denied) return denied;
    const body = await readJsonBody(context);
    const kind = String(body?.kind ?? '') as AgentRuleKind;
    const filename = String(body?.filename ?? '').trim();
    const content = String(body?.content ?? '');
    const dryRun = body?.dry_run === true;
    const requestedIds = Array.isArray(body?.instanceIds)
      ? body!.instanceIds.filter((id): id is string => typeof id === 'string')
      : [];

    if (!VALID_RULE_KINDS.has(kind)) {
      return context.json({ error: 'Invalid rule kind' }, 400);
    }
    if (!filename || !content.trim()) {
      return context.json({ error: 'filename and content are required' }, 400);
    }

    const targets = store
      .list()
      .filter((n) => n.enabled)
      .filter((n) => requestedIds.length === 0 || requestedIds.includes(n.instanceId));

    if (targets.length === 0) {
      return context.json({ error: 'No enabled target node agents selected' }, 400);
    }

    const results: FleetRuleRolloutResult[] = await Promise.all(
      targets.map(async (node): Promise<FleetRuleRolloutResult> => {
        const instanceName = resolveInstanceName(node.instanceId);
        try {
          const res = await agentClient.putRule(node, { kind, filename, content, dry_run: dryRun });
          return {
            instanceId: node.instanceId,
            instanceName,
            ok: true,
            dry_run: res.dry_run,
            filename: res.filename,
            snapshot_id: res.snapshot_id,
            output: res.output,
          };
        } catch (error) {
          return {
            instanceId: node.instanceId,
            instanceName,
            ok: false,
            error: error instanceof Error ? error.message : 'Rollout failed',
            detail: error instanceof AgentRequestError ? error.detail : undefined,
          };
        }
      }),
    );

    auditLog.record(context, {
      action: dryRun ? 'agent.fleet-rule-dry-run' : 'agent.fleet-rule-rollout',
      outcome: results.every((r) => r.ok) ? 'success' : 'failure',
      kind,
      filename,
      targets: targets.map((t) => t.instanceId),
      succeeded: results.filter((r) => r.ok).length,
      failed: results.filter((r) => !r.ok).length,
    });

    return context.json({ results });
  });

  // Per-node Audit & Hub routes
  app.get(`${root}/:instanceId/audit`, auth.ensureAuth, async (context) => {
    const denied = ensureCanManageSettings(context);
    if (denied) return denied;
    const resolved = requireNode(context);
    if ('response' in resolved) return resolved.response;
    try {
      return context.json(await agentClient.getAudit(resolved.node));
    } catch (error) {
      return handleError(context, error);
    }
  });

  app.get(`${root}/:instanceId/hub`, auth.ensureAuth, async (context) => {
    const denied = ensureCanManageSettings(context);
    if (denied) return denied;
    const resolved = requireNode(context);
    if ('response' in resolved) return resolved.response;
    const includeAll = context.req.query('all') === 'true' || context.req.query('all') === '1';
    try {
      return context.json(await agentClient.getHub(resolved.node, includeAll));
    } catch (error) {
      return handleError(context, error);
    }
  });

  app.post(`${root}/:instanceId/hub/update`, auth.ensureAuth, async (context) => {
    const denied = ensureCanManageSettings(context);
    if (denied) return denied;
    const resolved = requireNode(context);
    if ('response' in resolved) return resolved.response;
    try {
      const result = await agentClient.hubUpdate(resolved.node);
      auditLog.record(context, { action: 'agent.hub-update', outcome: 'success', instance_id: resolved.node.instanceId });
      return context.json(result);
    } catch (error) {
      return handleError(context, error);
    }
  });

  app.post(`${root}/:instanceId/hub/upgrade`, auth.ensureAuth, async (context) => {
    const denied = ensureCanManageSettings(context);
    if (denied) return denied;
    const resolved = requireNode(context);
    if ('response' in resolved) return resolved.response;
    try {
      const result = await agentClient.hubUpgrade(resolved.node);
      auditLog.record(context, { action: 'agent.hub-upgrade', outcome: 'success', instance_id: resolved.node.instanceId });
      return context.json(result);
    } catch (error) {
      return handleError(context, error);
    }
  });

  app.post(`${root}/:instanceId/hub/install`, auth.ensureAuth, async (context) => {
    const denied = ensureCanManageSettings(context);
    if (denied) return denied;
    const resolved = requireNode(context);
    if ('response' in resolved) return resolved.response;
    const body = await readJsonBody(context);
    const type = String(body?.type ?? '') as AgentHubItemType;
    const name = String(body?.name ?? '').trim();
    if (!VALID_HUB_TYPES.has(type) || !name) {
      return context.json({ error: 'Valid type and name are required' }, 400);
    }
    try {
      const result = await agentClient.hubInstall(resolved.node, type, name);
      auditLog.record(context, { action: 'agent.hub-install', outcome: 'success', instance_id: resolved.node.instanceId, type, name });
      return context.json(result);
    } catch (error) {
      return handleError(context, error);
    }
  });

  app.post(`${root}/:instanceId/hub/remove`, auth.ensureAuth, async (context) => {
    const denied = ensureCanManageSettings(context);
    if (denied) return denied;
    const resolved = requireNode(context);
    if ('response' in resolved) return resolved.response;
    const body = await readJsonBody(context);
    const type = String(body?.type ?? '') as AgentHubItemType;
    const name = String(body?.name ?? '').trim();
    if (!VALID_HUB_TYPES.has(type) || !name) {
      return context.json({ error: 'Valid type and name are required' }, 400);
    }
    try {
      const result = await agentClient.hubRemove(resolved.node, type, name);
      auditLog.record(context, { action: 'agent.hub-remove', outcome: 'success', instance_id: resolved.node.instanceId, type, name });
      return context.json(result);
    } catch (error) {
      return handleError(context, error);
    }
  });

  // Per-node Rules routes
  app.get(`${root}/:instanceId/rules`, auth.ensureAuth, async (context) => {
    const denied = ensureCanManageSettings(context);
    if (denied) return denied;
    const resolved = requireNode(context);
    if ('response' in resolved) return resolved.response;
    try {
      return context.json(await agentClient.listRules(resolved.node));
    } catch (error) {
      return handleError(context, error);
    }
  });

  app.put(`${root}/:instanceId/rules`, auth.ensureAuth, async (context) => {
    const denied = ensureCanManageSettings(context);
    if (denied) return denied;
    const resolved = requireNode(context);
    if ('response' in resolved) return resolved.response;
    const body = await readJsonBody(context);
    const kind = String(body?.kind ?? '') as AgentRuleKind;
    const filename = String(body?.filename ?? '').trim();
    const content = String(body?.content ?? '');
    const dry_run = body?.dry_run === true;
    if (!VALID_RULE_KINDS.has(kind) || !filename || !content.trim()) {
      return context.json({ error: 'kind, filename, and content are required' }, 400);
    }
    try {
      const result = await agentClient.putRule(resolved.node, { kind, filename, content, dry_run });
      if (!dry_run) {
        auditLog.record(context, { action: 'agent.rule-write', outcome: 'success', instance_id: resolved.node.instanceId, kind, filename: result.filename });
      }
      return context.json(result);
    } catch (error) {
      return handleError(context, error);
    }
  });

  app.delete(`${root}/:instanceId/rules`, auth.ensureAuth, async (context) => {
    const denied = ensureCanManageSettings(context);
    if (denied) return denied;
    const resolved = requireNode(context);
    if ('response' in resolved) return resolved.response;
    const body = await readJsonBody(context);
    const kind = String(body?.kind ?? '') as AgentRuleKind;
    const filename = String(body?.filename ?? '').trim();
    if (!VALID_RULE_KINDS.has(kind) || !filename) {
      return context.json({ error: 'kind and filename are required' }, 400);
    }
    try {
      const result = await agentClient.deleteRule(resolved.node, { kind, filename });
      auditLog.record(context, { action: 'agent.rule-delete', outcome: 'success', instance_id: resolved.node.instanceId, kind, filename: result.filename });
      return context.json(result);
    } catch (error) {
      return handleError(context, error);
    }
  });

  // Profiles (profiles.yaml) per-node & Fleet Rollout
  app.get(`${root}/:instanceId/profiles`, auth.ensureAuth, async (context) => {
    const denied = ensureCanManageSettings(context);
    if (denied) return denied;
    const resolved = requireNode(context);
    if ('response' in resolved) return resolved.response;
    try {
      return context.json(await agentClient.getProfiles(resolved.node));
    } catch (error) {
      return handleError(context, error);
    }
  });

  app.put(`${root}/:instanceId/profiles`, auth.ensureAuth, async (context) => {
    const denied = ensureCanManageSettings(context);
    if (denied) return denied;
    const resolved = requireNode(context);
    if ('response' in resolved) return resolved.response;
    const body = await readJsonBody(context);
    const content = String(body?.content ?? '');
    const dry_run = body?.dry_run === true;
    if (!content.trim()) {
      return context.json({ error: 'profiles.yaml content is required' }, 400);
    }
    try {
      const result = await agentClient.putProfiles(resolved.node, { content, dry_run });
      if (!dry_run) {
        auditLog.record(context, { action: 'agent.profile-write', outcome: 'success', instance_id: resolved.node.instanceId });
      }
      return context.json(result);
    } catch (error) {
      return handleError(context, error);
    }
  });

  app.post(`${root}/fleet/profiles`, auth.ensureAuth, async (context) => {
    const denied = ensureCanManageSettings(context);
    if (denied) return denied;
    const body = await readJsonBody(context);
    const content = String(body?.content ?? '');
    const dryRun = body?.dry_run === true;
    const requestedIds = Array.isArray(body?.instanceIds)
      ? body!.instanceIds.filter((id): id is string => typeof id === 'string')
      : [];
    if (!content.trim()) {
      return context.json({ error: 'profiles.yaml content is required' }, 400);
    }
    const targets = store
      .list()
      .filter((n) => n.enabled)
      .filter((n) => requestedIds.length === 0 || requestedIds.includes(n.instanceId));
    if (targets.length === 0) {
      return context.json({ error: 'No enabled target node agents selected' }, 400);
    }
    const results: FleetRuleRolloutResult[] = await Promise.all(
      targets.map(async (node): Promise<FleetRuleRolloutResult> => {
        const instanceName = resolveInstanceName(node.instanceId);
        try {
          const res = await agentClient.putProfiles(node, { content, dry_run: dryRun });
          return {
            instanceId: node.instanceId,
            instanceName,
            ok: true,
            dry_run: res.dry_run,
            filename: 'profiles.yaml',
            snapshot_id: res.snapshot_id,
            output: res.output,
          };
        } catch (error) {
          return {
            instanceId: node.instanceId,
            instanceName,
            ok: false,
            error: error instanceof Error ? error.message : 'Rollout failed',
            detail: error instanceof AgentRequestError ? error.detail : undefined,
          };
        }
      }),
    );
    auditLog.record(context, {
      action: dryRun ? 'agent.fleet-profile-dry-run' : 'agent.fleet-profile-rollout',
      outcome: results.every((r) => r.ok) ? 'success' : 'failure',
      targets: targets.map((t) => t.instanceId),
      succeeded: results.filter((r) => r.ok).length,
      failed: results.filter((r) => !r.ok).length,
    });
    return context.json({ results });
  });

  // Snapshots & Reload
  app.get(`${root}/:instanceId/snapshots`, auth.ensureAuth, async (context) => {
    const denied = ensureCanManageSettings(context);
    if (denied) return denied;
    const resolved = requireNode(context);
    if ('response' in resolved) return resolved.response;
    try {
      return context.json(await agentClient.listSnapshots(resolved.node));
    } catch (error) {
      return handleError(context, error);
    }
  });

  app.post(`${root}/:instanceId/snapshots/:snapshotId/restore`, auth.ensureAuth, async (context) => {
    const denied = ensureCanManageSettings(context);
    if (denied) return denied;
    const resolved = requireNode(context);
    if ('response' in resolved) return resolved.response;
    const snapshotId = String(context.req.param('snapshotId') ?? '');
    try {
      const result = await agentClient.restoreSnapshot(resolved.node, snapshotId);
      auditLog.record(context, { action: 'agent.snapshot-restore', outcome: 'success', instance_id: resolved.node.instanceId, snapshot_id: snapshotId });
      return context.json(result);
    } catch (error) {
      return handleError(context, error);
    }
  });

  app.post(`${root}/:instanceId/reload`, auth.ensureAuth, async (context) => {
    const denied = ensureCanManageSettings(context);
    if (denied) return denied;
    const resolved = requireNode(context);
    if ('response' in resolved) return resolved.response;
    try {
      const result = await agentClient.reloadService(resolved.node);
      auditLog.record(context, { action: 'agent.service-reload', outcome: 'success', instance_id: resolved.node.instanceId });
      return context.json(result);
    } catch (error) {
      return handleError(context, error);
    }
  });

  app.post(`${root}/fleet/update`, auth.ensureAuth, async (context) => {
    const denied = ensureCanManageSettings(context);
    if (denied) return denied;
    const targets = store.list().filter((n) => n.enabled);
    const results = await Promise.all(
      targets.map(async (node) => {
        const instanceName = resolveInstanceName(node.instanceId);
        try {
          const res = await agentClient.selfUpdate(node);
          return { instanceId: node.instanceId, instanceName, ok: true, ...res };
        } catch (error) {
          return {
            instanceId: node.instanceId,
            instanceName,
            ok: false,
            error: error instanceof Error ? error.message : 'Update failed',
          };
        }
      }),
    );
    return context.json({ results });
  });
}
