import { Hono } from 'hono';
import { describe, expect, it } from 'vitest';
import type { DashboardAuth } from '../app-auth';
import type { AuditLogger } from '../audit-log';
import type { CrowdsecDatabase } from '../database';
import { createNotificationSecretStore } from '../notifications/secret-store';
import { createAgentEnrollmentStore, slugifyNodeId } from './enrollment-store';
import { registerAgentRoutes } from './routes';

function createMemoryDatabase(): CrowdsecDatabase {
  const meta = new Map<string, string>();
  return {
    getMeta: (key: string) => {
      const value = meta.get(key);
      return value !== undefined ? { key, value } : undefined;
    },
    setMeta: (key: string, value: string) => {
      meta.set(key, value);
    },
  } as unknown as CrowdsecDatabase;
}

describe('slugifyNodeId', () => {
  it('normalizes hostnames to valid lowercase IDs', () => {
    expect(slugifyNodeId('web.lechner-widmann.eu')).toBe('web-lechner-widmann-eu');
    expect(slugifyNodeId('  Proxmox_01.local  ')).toBe('proxmox_01-local');
  });

  it('generates a fallback node ID for non-alphanumeric hostnames', () => {
    expect(slugifyNodeId('---')).toMatch(/^node-[a-f0-9]{8}$/);
  });
});

describe('createAgentEnrollmentStore', () => {
  it('hashes enrollment tokens at rest, verifies them, and supports revocation', () => {
    const db = createMemoryDatabase();
    const secretStore = createNotificationSecretStore('test-secret-key-for-enrollment');
    const store = createAgentEnrollmentStore(db, secretStore);

    expect(store.getTokenStatus()).toEqual({ active: false });

    const created = store.createToken(30);
    expect(created.active).toBe(true);
    expect(created.token).toHaveLength(64);
    expect(store.getTokenStatus().active).toBe(true);

    // Token must never be stored in plaintext
    const rawTokenMeta = db.getMeta('node_agent_enrollment_token')?.value ?? '';
    expect(rawTokenMeta).not.toContain(created.token);

    expect(store.verifyToken(created.token)).toBe(true);
    expect(store.verifyToken('wrong-token')).toBe(false);

    expect(store.revokeToken()).toBe(true);
    expect(store.getTokenStatus()).toEqual({ active: false });
    expect(store.verifyToken(created.token)).toBe(false);
  });

  it('encrypts pending agent tokens at rest, deduplicates by hostname/URL, and never exposes tokens in listPending', () => {
    const db = createMemoryDatabase();
    const secretStore = createNotificationSecretStore('test-secret-key-for-enrollment');
    const store = createAgentEnrollmentStore(db, secretStore);

    const first = store.submit({
      hostname: 'web.lechner-widmann.eu',
      agentUrl: 'http://57.129.104.113:8095/',
      agentToken: 'secret-agent-token-1234567890',
      remoteIp: '57.129.104.113',
      os: 'linux',
      arch: 'amd64',
      crowdsecVersion: 'v1.8.3',
    });

    expect(first.suggestedId).toBe('web-lechner-widmann-eu');
    expect(first.agentUrl).toBe('http://57.129.104.113:8095');
    expect(first.hasAgentToken).toBe(true);
    expect('agentToken' in first).toBe(false);

    // Must be encrypted at rest in SQLite meta
    const rawPendingMeta = db.getMeta('node_agent_enrollments')?.value ?? '';
    expect(rawPendingMeta.startsWith('enc:v1:')).toBe(true);
    expect(rawPendingMeta).not.toContain('secret-agent-token-1234567890');

    // Re-submitting same host deduplicates instead of creating duplicate entries
    const second = store.submit({
      hostname: 'web.lechner-widmann.eu',
      agentUrl: 'http://57.129.104.113:8095',
      agentToken: 'updated-agent-token-0987654321',
    });
    expect(second.id).toBe(first.id);
    expect(store.listPending()).toHaveLength(1);
    expect(store.getPending(first.id)?.agentToken).toBe('updated-agent-token-0987654321');

    expect(store.removePending(first.id)).toBe(true);
    expect(store.listPending()).toHaveLength(0);
  });
});

describe('agent enrollment HTTP routes', () => {
  function setupApp() {
    const app = new Hono();
    const db = createMemoryDatabase();
    const secretStore = createNotificationSecretStore('test-secret-key-for-routes');
    const auditEvents: Array<Record<string, unknown>> = [];
    const auth = {
      ensureAuth: async (_c: unknown, next: () => Promise<void>) => {
        await next();
      },
    } as unknown as DashboardAuth;
    const auditLog = {
      record: (_c: unknown, entry: Record<string, unknown>) => {
        auditEvents.push(entry);
      },
    } as unknown as AuditLogger;

    registerAgentRoutes({
      app,
      basePath: '',
      instances: [{ id: 'dokploy', name: 'dokploy.goover.dev' }],
      database: db,
      secretStore,
      auth,
      auditLog,
      ensureCanManageSettings: () => null,
    });

    return { app, auditEvents };
  }

  it('supports full enrollment lifecycle: create token -> submit -> list pending -> approve as standalone node', async () => {
    const { app, auditEvents } = setupApp();

    // 1. Reject enrollment without valid token
    const unauthRes = await app.request('/api/agents/enroll', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: 'Bearer invalid' },
      body: JSON.stringify({
        hostname: 'web.lechner-widmann.eu',
        agentUrl: 'http://57.129.104.113:8095',
        agentToken: 'token-1234567890abcdef',
      }),
    });
    expect(unauthRes.status).toBe(401);

    // 2. Admin creates short-lived enrollment token
    const tokenRes = await app.request('/api/agents/enroll/token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ttlMinutes: 30 }),
    });
    expect(tokenRes.status).toBe(200);
    const tokenBody = (await tokenRes.json()) as { token: string; active: boolean };
    expect(tokenBody.active).toBe(true);

    // 3. New server submits enrollment with Bearer token
    const enrollRes = await app.request('/api/agents/enroll', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${tokenBody.token}`,
      },
      body: JSON.stringify({
        hostname: 'web.lechner-widmann.eu',
        agentUrl: 'http://57.129.104.113:8095',
        agentToken: 'agent-secret-token-1234567890',
        crowdsecVersion: 'v1.8.3',
      }),
    });
    expect(enrollRes.status).toBe(202);
    const enrollBody = (await enrollRes.json()) as { enrollment: { id: string } };
    const pendingId = enrollBody.enrollment.id;

    // 4. Pending list shows the server without exposing agentToken
    const listRes = await app.request('/api/agents/enroll/pending');
    expect(listRes.status).toBe(200);
    const listBody = (await listRes.json()) as { pending: Array<Record<string, unknown>> };
    expect(listBody.pending).toHaveLength(1);
    expect(listBody.pending[0].hostname).toBe('web.lechner-widmann.eu');
    expect(listBody.pending[0].agentToken).toBeUndefined();

    // 5. Admin approves as standalone node
    const approveRes = await app.request(`/api/agents/enroll/pending/${pendingId}/approve`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        instanceId: 'web-lechner-widmann',
        displayName: 'web.lechner-widmann.eu',
      }),
    });
    expect(approveRes.status).toBe(200);
    const approveBody = (await approveRes.json()) as { node: { instanceId: string; isStandalone?: boolean } };
    expect(approveBody.node.instanceId).toBe('web-lechner-widmann');
    expect(approveBody.node.isStandalone).toBe(true);

    // 6. Approved node now appears in GET /api/agents alongside configured instances
    const agentsRes = await app.request('/api/agents');
    expect(agentsRes.status).toBe(200);
    const agentsBody = (await agentsRes.json()) as { nodes: Array<{ instanceId: string; instanceName: string; isStandalone?: boolean }> };
    expect(agentsBody.nodes.map((n) => n.instanceId)).toEqual(['dokploy', 'web-lechner-widmann']);
    expect(agentsBody.nodes[1].instanceName).toBe('web.lechner-widmann.eu');
    expect(agentsBody.nodes[1].isStandalone).toBe(true);

    // 7. Pending list is now empty and audit log recorded actions
    const pendingAfter = (await (await app.request('/api/agents/enroll/pending')).json()) as { pending: unknown[] };
    expect(pendingAfter.pending).toHaveLength(0);
    expect(auditEvents.some((e) => e.action === 'agent.enroll-approve')).toBe(true);
  });

  it('supports rejecting a pending enrollment request', async () => {
    const { app } = setupApp();
    const tokenBody = (await (
      await app.request('/api/agents/enroll/token', { method: 'POST' })
    ).json()) as { token: string };

    const enrollBody = (await (
      await app.request('/api/agents/enroll', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${tokenBody.token}` },
        body: JSON.stringify({
          hostname: 'rogue.example.com',
          agentUrl: 'http://198.51.100.10:8095',
          agentToken: 'agent-secret-token-1234567890',
        }),
      })
    ).json()) as { enrollment: { id: string } };

    const rejectRes = await app.request(`/api/agents/enroll/pending/${enrollBody.enrollment.id}/reject`, {
      method: 'POST',
    });
    expect(rejectRes.status).toBe(200);

    const pendingAfter = (await (await app.request('/api/agents/enroll/pending')).json()) as { pending: unknown[] };
    expect(pendingAfter.pending).toHaveLength(0);
  });
});
