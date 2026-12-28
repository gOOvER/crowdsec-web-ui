import crypto from 'node:crypto';
import type {
  AgentEnrollmentTokenCreated,
  AgentEnrollmentTokenStatus,
  PendingAgentEnrollment,
} from '../../shared/agent';
import type { CrowdsecDatabase } from '../database';
import type { NotificationSecretStore } from '../notifications/secret-store';
import { normalizeAgentUrl } from './store';

const ENROLLMENT_TOKEN_META_KEY = 'node_agent_enrollment_token';
const ENROLLMENTS_META_KEY = 'node_agent_enrollments';
const MAX_PENDING_ENROLLMENTS = 25;
const DEFAULT_TOKEN_TTL_MINUTES = 30;
const MIN_TOKEN_TTL_MINUTES = 5;
const MAX_TOKEN_TTL_MINUTES = 1440;

export const VALID_NODE_ID_PATTERN = /^[a-z0-9](?:[a-z0-9_-]{0,62})$/;

export interface StoredPendingEnrollment extends PendingAgentEnrollment {
  agentToken: string;
}

interface StoredEnrollmentToken {
  tokenHash: string;
  createdAt: string;
  expiresAt: string;
}

export interface SubmitEnrollmentInput {
  hostname: string;
  agentUrl: string;
  agentToken: string;
  remoteIp?: string;
  os?: string;
  arch?: string;
  crowdsecVersion?: string;
  agentVersion?: string;
  lapiUrl?: string;
}

export interface AgentEnrollmentStore {
  createToken: (ttlMinutes?: number) => AgentEnrollmentTokenCreated;
  getTokenStatus: () => AgentEnrollmentTokenStatus;
  revokeToken: () => boolean;
  verifyToken: (candidate: string) => boolean;
  submit: (input: SubmitEnrollmentInput) => PendingAgentEnrollment;
  listPending: () => PendingAgentEnrollment[];
  getPending: (id: string) => StoredPendingEnrollment | null;
  removePending: (id: string) => boolean;
}

function sha256Hex(value: string): string {
  return crypto.createHash('sha256').update(value, 'utf8').digest('hex');
}

function sanitizeShortText(value: unknown, maxLen: number): string | undefined {
  if (typeof value !== 'string') return undefined;
  const cleaned = value.trim().replace(/[\r\n\t]+/g, ' ');
  if (!cleaned) return undefined;
  return cleaned.slice(0, maxLen);
}

export function slugifyNodeId(hostname: string): string {
  const base = hostname
    .toLowerCase()
    .replace(/[^a-z0-9_-]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 63);
  if (base && VALID_NODE_ID_PATTERN.test(base)) {
    return base;
  }
  return `node-${crypto.randomBytes(4).toString('hex')}`;
}

function toPublicPending(entry: StoredPendingEnrollment): PendingAgentEnrollment {
  return {
    id: entry.id,
    hostname: entry.hostname,
    suggestedId: entry.suggestedId,
    agentUrl: entry.agentUrl,
    ...(entry.remoteIp ? { remoteIp: entry.remoteIp } : {}),
    ...(entry.os ? { os: entry.os } : {}),
    ...(entry.arch ? { arch: entry.arch } : {}),
    ...(entry.crowdsecVersion ? { crowdsecVersion: entry.crowdsecVersion } : {}),
    ...(entry.agentVersion ? { agentVersion: entry.agentVersion } : {}),
    ...(entry.lapiUrl ? { lapiUrl: entry.lapiUrl } : {}),
    hasAgentToken: Boolean(entry.agentToken),
    createdAt: entry.createdAt,
  };
}

export function createAgentEnrollmentStore(
  database: CrowdsecDatabase,
  secretStore: NotificationSecretStore,
): AgentEnrollmentStore {
  function readToken(): StoredEnrollmentToken | null {
    const raw = database.getMeta(ENROLLMENT_TOKEN_META_KEY)?.value;
    if (!raw) return null;
    try {
      const parsed = JSON.parse(raw) as Partial<StoredEnrollmentToken>;
      if (
        typeof parsed.tokenHash !== 'string'
        || typeof parsed.createdAt !== 'string'
        || typeof parsed.expiresAt !== 'string'
      ) {
        return null;
      }
      if (Date.parse(parsed.expiresAt) <= Date.now()) {
        return null;
      }
      return {
        tokenHash: parsed.tokenHash,
        createdAt: parsed.createdAt,
        expiresAt: parsed.expiresAt,
      };
    } catch {
      return null;
    }
  }

  function readPendingMap(): Record<string, StoredPendingEnrollment> {
    const raw = database.getMeta(ENROLLMENTS_META_KEY)?.value;
    if (!raw) return {};
    try {
      const { config } = secretStore.parseConfig(raw);
      const items = config.pending;
      if (!items || typeof items !== 'object' || Array.isArray(items)) return {};
      const out: Record<string, StoredPendingEnrollment> = {};
      for (const [id, entry] of Object.entries(items as Record<string, unknown>)) {
        if (!entry || typeof entry !== 'object') continue;
        const rec = entry as Record<string, unknown>;
        if (
          typeof rec.hostname !== 'string'
          || typeof rec.agentUrl !== 'string'
          || typeof rec.agentToken !== 'string'
        ) {
          continue;
        }
        out[id] = {
          id,
          hostname: rec.hostname,
          suggestedId: typeof rec.suggestedId === 'string' && VALID_NODE_ID_PATTERN.test(rec.suggestedId)
            ? rec.suggestedId
            : slugifyNodeId(rec.hostname),
          agentUrl: rec.agentUrl,
          agentToken: rec.agentToken,
          remoteIp: typeof rec.remoteIp === 'string' ? rec.remoteIp : undefined,
          os: typeof rec.os === 'string' ? rec.os : undefined,
          arch: typeof rec.arch === 'string' ? rec.arch : undefined,
          crowdsecVersion: typeof rec.crowdsecVersion === 'string' ? rec.crowdsecVersion : undefined,
          agentVersion: typeof rec.agentVersion === 'string' ? rec.agentVersion : undefined,
          lapiUrl: typeof rec.lapiUrl === 'string' ? rec.lapiUrl : undefined,
          hasAgentToken: Boolean(rec.agentToken),
          createdAt: typeof rec.createdAt === 'string' ? rec.createdAt : new Date().toISOString(),
        };
      }
      return out;
    } catch {
      return {};
    }
  }

  function persistPendingMap(map: Record<string, StoredPendingEnrollment>): void {
    const hasSecrets = Object.values(map).some((entry) => Boolean(entry.agentToken));
    const serialized = secretStore.serializeConfig({ pending: map }, hasSecrets && secretStore.hasKey());
    database.setMeta(ENROLLMENTS_META_KEY, serialized);
  }

  return {
    createToken(ttlMinutes = DEFAULT_TOKEN_TTL_MINUTES) {
      const clampedTtl = Math.min(
        MAX_TOKEN_TTL_MINUTES,
        Math.max(MIN_TOKEN_TTL_MINUTES, Math.round(Number(ttlMinutes) || DEFAULT_TOKEN_TTL_MINUTES)),
      );
      const token = crypto.randomBytes(32).toString('hex');
      const now = Date.now();
      const createdAt = new Date(now).toISOString();
      const expiresAt = new Date(now + clampedTtl * 60_000).toISOString();
      const record: StoredEnrollmentToken = {
        tokenHash: sha256Hex(token),
        createdAt,
        expiresAt,
      };
      database.setMeta(ENROLLMENT_TOKEN_META_KEY, JSON.stringify(record));
      return {
        active: true,
        token,
        createdAt,
        expiresAt,
      };
    },

    getTokenStatus() {
      const stored = readToken();
      if (!stored) return { active: false };
      return {
        active: true,
        createdAt: stored.createdAt,
        expiresAt: stored.expiresAt,
      };
    },

    revokeToken() {
      const existed = readToken() !== null;
      database.setMeta(ENROLLMENT_TOKEN_META_KEY, '');
      return existed;
    },

    verifyToken(candidate) {
      const stored = readToken();
      if (!stored || !candidate || typeof candidate !== 'string') return false;
      const candidateHash = sha256Hex(candidate.trim());
      const expectedBuf = Buffer.from(stored.tokenHash, 'hex');
      const actualBuf = Buffer.from(candidateHash, 'hex');
      if (expectedBuf.length !== actualBuf.length) return false;
      return crypto.timingSafeEqual(expectedBuf, actualBuf);
    },

    submit(input) {
      const hostname = sanitizeShortText(input.hostname, 128);
      if (!hostname) {
        throw new Error('hostname is required');
      }
      const normalizedUrl = normalizeAgentUrl(input.agentUrl);
      const agentToken = typeof input.agentToken === 'string' ? input.agentToken.trim() : '';
      if (agentToken.length < 16) {
        throw new Error('agentToken must be at least 16 characters long');
      }
      let normalizedLapiUrl: string | undefined;
      if (input.lapiUrl && input.lapiUrl.trim()) {
        normalizedLapiUrl = normalizeAgentUrl(input.lapiUrl);
      }

      const pending = readPendingMap();
      const existing = Object.values(pending).find(
        (item) => item.agentUrl === normalizedUrl || item.hostname.toLowerCase() === hostname.toLowerCase(),
      );
      if (!existing && Object.keys(pending).length >= MAX_PENDING_ENROLLMENTS) {
        throw new Error(`Maximum of ${MAX_PENDING_ENROLLMENTS} pending enrollment requests reached`);
      }

      const id = existing?.id ?? crypto.randomUUID();
      const entry: StoredPendingEnrollment = {
        id,
        hostname,
        suggestedId: slugifyNodeId(hostname),
        agentUrl: normalizedUrl,
        agentToken,
        remoteIp: sanitizeShortText(input.remoteIp, 64),
        os: sanitizeShortText(input.os, 64),
        arch: sanitizeShortText(input.arch, 32),
        crowdsecVersion: sanitizeShortText(input.crowdsecVersion, 96),
        agentVersion: sanitizeShortText(input.agentVersion, 64),
        lapiUrl: normalizedLapiUrl,
        hasAgentToken: true,
        createdAt: new Date().toISOString(),
      };
      pending[id] = entry;
      persistPendingMap(pending);
      return toPublicPending(entry);
    },

    listPending() {
      return Object.values(readPendingMap())
        .sort((a, b) => Date.parse(b.createdAt) - Date.parse(a.createdAt))
        .map(toPublicPending);
    },

    getPending(id) {
      return readPendingMap()[id] ?? null;
    },

    removePending(id) {
      const pending = readPendingMap();
      if (!pending[id]) return false;
      delete pending[id];
      persistPendingMap(pending);
      return true;
    },
  };
}
