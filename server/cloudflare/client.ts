import type {
  CloudflareAccessMode,
  CloudflareAccessRule,
  CloudflareAccessTarget,
  CloudflareAnalytics24h,
  CloudflareCapabilityCheck,
  CloudflareSecurityLevel,
  CloudflareTokenVerifyResult,
  CloudflareWafRule,
  CloudflareZoneSecurityState,
  CloudflareZoneSummary,
} from '../../shared/cloudflare';

const CF_API_BASE = 'https://api.cloudflare.com/client/v4';
export const CROWDSEC_CF_NOTE_PREFIX = '[crowdsec-web-ui]';
export const CROWDSEC_CF_SYNC_NOTE_PREFIX = '[crowdsec-web-ui:sync]';
const MAX_PAGINATION_PAGES = 50;

export class CloudflareApiError extends Error {
  constructor(message: string, readonly status: number) {
    super(message);
  }
}

interface CfResultInfo {
  page?: number;
  per_page?: number;
  total_pages?: number;
  count?: number;
  total_count?: number;
}

interface CfEnvelope<T> {
  success: boolean;
  errors?: Array<{ code?: number; message?: string }>;
  result: T;
  result_info?: CfResultInfo;
}

async function cfRequestWithMeta<T>(
  apiToken: string,
  method: string,
  path: string,
  body?: unknown,
): Promise<{ result: T; resultInfo?: CfResultInfo }> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 20_000);
  try {
    const res = await fetch(`${CF_API_BASE}${path}`, {
      method,
      headers: {
        Authorization: `Bearer ${apiToken}`,
        'Content-Type': 'application/json',
      },
      body: body !== undefined ? JSON.stringify(body) : undefined,
      signal: controller.signal,
    });
    const text = await res.text();
    let parsed: CfEnvelope<T> | null = null;
    try {
      parsed = text ? (JSON.parse(text) as CfEnvelope<T>) : null;
    } catch {
      parsed = null;
    }
    if (!res.ok || !parsed?.success) {
      const errMsg = parsed?.errors?.map((e) => e.message).filter(Boolean).join('; ')
        || `Cloudflare API HTTP ${res.status}`;
      throw new CloudflareApiError(errMsg, res.status || 502);
    }
    return { result: parsed.result, resultInfo: parsed.result_info };
  } catch (error) {
    if (error instanceof CloudflareApiError) throw error;
    if (error instanceof Error && error.name === 'AbortError') {
      throw new CloudflareApiError('Cloudflare API request timed out', 504);
    }
    throw new CloudflareApiError(
      error instanceof Error ? error.message : 'Cloudflare API request failed',
      502,
    );
  } finally {
    clearTimeout(timer);
  }
}

async function cfRequest<T>(
  apiToken: string,
  method: string,
  path: string,
  body?: unknown,
): Promise<T> {
  const { result } = await cfRequestWithMeta<T>(apiToken, method, path, body);
  return result;
}

export const cloudflareClient = {
  async listZones(apiToken: string): Promise<CloudflareZoneSummary[]> {
    type RawZone = {
      id: string;
      name: string;
      status: string;
      plan?: { name?: string };
      account?: { id?: string };
    };
    const zones: CloudflareZoneSummary[] = [];
    for (let page = 1; page <= MAX_PAGINATION_PAGES; page++) {
      const { result, resultInfo } = await cfRequestWithMeta<RawZone[]>(
        apiToken,
        'GET',
        `/zones?per_page=50&page=${page}`,
      );
      for (const z of result) {
        zones.push({
          id: z.id,
          name: z.name,
          status: z.status,
          plan: z.plan?.name ?? 'Free',
          accountId: z.account?.id ?? '',
        });
      }
      const totalPages = resultInfo?.total_pages ?? 1;
      if (page >= totalPages || result.length === 0) break;
    }
    return zones;
  },

  async getZoneSecurityState(apiToken: string, zoneId: string): Promise<CloudflareZoneSecurityState> {
    const [zone, settings, botRes, analytics] = await Promise.all([
      cfRequest<{ id: string; name: string; plan?: { name?: string } }>(apiToken, 'GET', `/zones/${zoneId}`),
      cfRequest<Array<{ id: string; value: unknown }>>(apiToken, 'GET', `/zones/${zoneId}/settings`),
      cfRequest<{ fight_mode?: boolean }>(apiToken, 'GET', `/zones/${zoneId}/bot_management`).catch(() => ({ fight_mode: false })),
      this.getAnalytics24h(apiToken, zoneId).catch(() => undefined),
    ]);

    const settingMap = new Map(settings.map((s) => [s.id, s.value]));
    const secLevel = String(settingMap.get('security_level') ?? 'medium') as CloudflareSecurityLevel;

    return {
      zoneId: zone.id,
      zoneName: zone.name,
      plan: zone.plan?.name ?? 'Free',
      securityLevel: secLevel,
      underAttack: secLevel === 'under_attack',
      alwaysUseHttps: settingMap.get('always_use_https') === 'on',
      minTlsVersion: String(settingMap.get('min_tls_version') ?? '1.2'),
      sslMode: String(settingMap.get('ssl') ?? 'full'),
      browserCheck: settingMap.get('browser_check') === 'on',
      botFightMode: botRes?.fight_mode === true,
      developmentMode: settingMap.get('development_mode') === 'on',
      analytics24h: analytics,
    };
  },

  async getAnalytics24h(apiToken: string, zoneId: string): Promise<CloudflareAnalytics24h> {
    const since = new Date(Date.now() - 24 * 60 * 60 * 1000).toISOString();
    const query = `query($zoneTag: string!, $since: Time!) {
      viewer {
        zones(filter: { zoneTag: $zoneTag }) {
          httpRequests1hGroups(limit: 25, filter: { datetime_geq: $since }) {
            sum { requests cachedRequests threats bytes pageViews }
          }
        }
      }
    }`;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 20_000);
    try {
      const res = await fetch(`${CF_API_BASE}/graphql`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${apiToken}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ query, variables: { zoneTag: zoneId, since } }),
        signal: controller.signal,
      });
      const text = await res.text();
      let json: {
        errors?: Array<{ message?: string }>;
        data?: {
          viewer?: {
            zones?: Array<{
              httpRequests1hGroups?: Array<{
                sum?: { requests?: number; cachedRequests?: number; threats?: number; bytes?: number; pageViews?: number };
              }>;
            }>;
          };
        };
      } | null = null;
      try {
        json = text ? JSON.parse(text) : null;
      } catch {
        json = null;
      }
      if (!res.ok) {
        const msg = json?.errors?.map((e) => e.message).filter(Boolean).join('; ')
          || `Cloudflare GraphQL HTTP ${res.status}`;
        throw new CloudflareApiError(msg, res.status || 502);
      }
      if (!json || (Array.isArray(json.errors) && json.errors.length > 0)) {
        const msg = json?.errors?.map((e) => e.message).filter(Boolean).join('; ')
          || 'Cloudflare GraphQL returned an invalid response';
        throw new CloudflareApiError(msg, 403);
      }
      const groups = json.data?.viewer?.zones?.[0]?.httpRequests1hGroups ?? [];
      return groups.reduce<CloudflareAnalytics24h>(
        (acc, g) => ({
          requests: acc.requests + (g.sum?.requests ?? 0),
          cachedRequests: acc.cachedRequests + (g.sum?.cachedRequests ?? 0),
          threats: acc.threats + (g.sum?.threats ?? 0),
          bandwidthBytes: acc.bandwidthBytes + (g.sum?.bytes ?? 0),
          pageViews: acc.pageViews + (g.sum?.pageViews ?? 0),
        }),
        { requests: 0, cachedRequests: 0, threats: 0, bandwidthBytes: 0, pageViews: 0 },
      );
    } catch (error) {
      if (error instanceof CloudflareApiError) throw error;
      if (error instanceof Error && error.name === 'AbortError') {
        throw new CloudflareApiError('Cloudflare GraphQL request timed out', 504);
      }
      throw new CloudflareApiError(
        error instanceof Error ? error.message : 'Cloudflare GraphQL request failed',
        502,
      );
    } finally {
      clearTimeout(timer);
    }
  },

  async patchZoneSetting(apiToken: string, zoneId: string, settingId: string, value: string): Promise<void> {
    await cfRequest(apiToken, 'PATCH', `/zones/${zoneId}/settings/${encodeURIComponent(settingId)}`, { value });
  },

  async setBotFightMode(apiToken: string, zoneId: string, enabled: boolean): Promise<void> {
    await cfRequest(apiToken, 'PUT', `/zones/${zoneId}/bot_management`, { fight_mode: enabled });
  },

  async purgeEverything(apiToken: string, zoneId: string): Promise<void> {
    await cfRequest(apiToken, 'POST', `/zones/${zoneId}/purge_cache`, { purge_everything: true });
  },

  async listAccessRules(apiToken: string, zoneId: string, perPage = 100): Promise<CloudflareAccessRule[]> {
    type RawAccessRule = {
      id: string;
      mode: CloudflareAccessMode;
      notes?: string;
      created_on?: string;
      configuration: { target: string; value: string };
    };
    const all: CloudflareAccessRule[] = [];
    for (let page = 1; page <= MAX_PAGINATION_PAGES; page++) {
      const { result, resultInfo } = await cfRequestWithMeta<RawAccessRule[]>(
        apiToken,
        'GET',
        `/zones/${zoneId}/firewall/access_rules/rules?per_page=${perPage}&page=${page}`,
      );
      for (const r of result) {
        all.push({
          id: r.id,
          mode: r.mode,
          notes: r.notes ?? '',
          created_on: r.created_on,
          configuration: r.configuration,
          managedByCrowdsec: (r.notes ?? '').startsWith(CROWDSEC_CF_SYNC_NOTE_PREFIX),
        });
      }
      const totalPages = resultInfo?.total_pages ?? 1;
      if (page >= totalPages || result.length === 0) break;
    }
    return all;
  },

  async createAccessRule(
    apiToken: string,
    zoneId: string,
    input: { target: CloudflareAccessTarget; value: string; mode: CloudflareAccessMode; notes: string },
  ): Promise<CloudflareAccessRule> {
    const r = await cfRequest<{
      id: string;
      mode: CloudflareAccessMode;
      notes?: string;
      created_on?: string;
      configuration: { target: string; value: string };
    }>(apiToken, 'POST', `/zones/${zoneId}/firewall/access_rules/rules`, {
      mode: input.mode,
      configuration: { target: input.target, value: input.value },
      notes: input.notes,
    });
    return {
      id: r.id,
      mode: r.mode,
      notes: r.notes ?? '',
      created_on: r.created_on,
      configuration: r.configuration,
      managedByCrowdsec: (r.notes ?? '').startsWith(CROWDSEC_CF_SYNC_NOTE_PREFIX),
    };
  },

  async updateAccessRule(
    apiToken: string,
    zoneId: string,
    ruleId: string,
    input: { mode: CloudflareAccessMode; notes: string },
  ): Promise<CloudflareAccessRule> {
    const r = await cfRequest<{
      id: string;
      mode: CloudflareAccessMode;
      notes?: string;
      created_on?: string;
      configuration: { target: string; value: string };
    }>(apiToken, 'PATCH', `/zones/${zoneId}/firewall/access_rules/rules/${encodeURIComponent(ruleId)}`, {
      mode: input.mode,
      notes: input.notes,
    });
    return {
      id: r.id,
      mode: r.mode,
      notes: r.notes ?? '',
      created_on: r.created_on,
      configuration: r.configuration,
      managedByCrowdsec: (r.notes ?? '').startsWith(CROWDSEC_CF_SYNC_NOTE_PREFIX),
    };
  },

  async deleteAccessRule(apiToken: string, zoneId: string, ruleId: string): Promise<void> {
    await cfRequest(apiToken, 'DELETE', `/zones/${zoneId}/firewall/access_rules/rules/${encodeURIComponent(ruleId)}`);
  },

  async listWafCustomRules(apiToken: string, zoneId: string): Promise<CloudflareWafRule[]> {
    try {
      const ruleset = await cfRequest<{
        rules?: Array<{ id: string; description?: string; expression: string; action: string; enabled?: boolean }>;
      }>(apiToken, 'GET', `/zones/${zoneId}/rulesets/phases/http_request_firewall_custom/entrypoint`);
      return (ruleset.rules ?? []).map((r) => ({
        id: r.id,
        description: r.description ?? '(unnamed rule)',
        expression: r.expression,
        action: r.action,
        enabled: r.enabled !== false,
      }));
    } catch {
      return [];
    }
  },

  async fetchOfficialCloudflareIps(): Promise<{ ipv4: string[]; ipv6: string[] }> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 15_000);
    try {
      const [v4Res, v6Res] = await Promise.all([
        fetch('https://www.cloudflare.com/ips-v4', { signal: controller.signal }),
        fetch('https://www.cloudflare.com/ips-v6', { signal: controller.signal }),
      ]);
      if (!v4Res.ok) {
        throw new CloudflareApiError(`Failed to download Cloudflare IPv4 list (HTTP ${v4Res.status})`, 502);
      }
      if (!v6Res.ok) {
        throw new CloudflareApiError(`Failed to download Cloudflare IPv6 list (HTTP ${v6Res.status})`, 502);
      }
      const ipv4Re = /^\d{1,3}(?:\.\d{1,3}){3}\/\d{1,2}$/;
      const ipv6Re = /^[0-9a-fA-F:]+\/\d{1,3}$/;
      const ipv4 = (await v4Res.text()).split('\n').map((s) => s.trim()).filter((s) => ipv4Re.test(s));
      const ipv6 = (await v6Res.text()).split('\n').map((s) => s.trim()).filter((s) => ipv6Re.test(s));
      if (ipv4.length === 0 || ipv6.length === 0) {
        throw new CloudflareApiError('Official Cloudflare IP list download returned empty IPv4 or IPv6 ranges', 502);
      }
      return { ipv4, ipv6 };
    } catch (error) {
      if (error instanceof CloudflareApiError) throw error;
      if (error instanceof Error && error.name === 'AbortError') {
        throw new CloudflareApiError('Cloudflare IP list download timed out', 504);
      }
      throw new CloudflareApiError(
        error instanceof Error ? error.message : 'Failed to download Cloudflare IP lists',
        502,
      );
    } finally {
      clearTimeout(timer);
    }
  },

  async verifyToken(apiToken: string, preferredZoneId?: string): Promise<CloudflareTokenVerifyResult> {
    let status = 'invalid';
    let expiresOn: string | null = null;
    try {
      const verify = await cfRequest<{ id?: string; status?: string; expires_on?: string | null }>(
        apiToken,
        'GET',
        '/user/tokens/verify',
      );
      status = verify.status ?? 'active';
      expiresOn = verify.expires_on ?? null;
    } catch (error) {
      return {
        valid: false,
        status: 'invalid',
        zones: [],
        capabilities: [],
        error: error instanceof Error ? error.message : 'Token verification failed',
      };
    }

    let zones: CloudflareZoneSummary[] = [];
    try {
      zones = await this.listZones(apiToken);
    } catch {
      zones = [];
    }

    const targetZone =
      (preferredZoneId ? zones.find((z) => z.id === preferredZoneId) : undefined)
      ?? (preferredZoneId ? { id: preferredZoneId, name: preferredZoneId, status: 'unknown', plan: 'Unknown', accountId: '' } : zones[0]);

    if (!targetZone) {
      return {
        valid: status === 'active',
        status,
        expiresOn,
        testedZone: null,
        zones,
        capabilities: [
          { key: 'zones', label: 'Zonen auflisten', scope: 'Zone:Read', ok: false, detail: 'Keine Zonen sichtbar oder fehlendes Zone:Read Recht' },
        ],
      };
    }

    const probe = async (
      key: string,
      label: string,
      scope: string,
      fn: () => Promise<unknown>,
    ): Promise<CloudflareCapabilityCheck> => {
      try {
        await fn();
        return { key, label, scope, ok: true };
      } catch (err) {
        return {
          key,
          label,
          scope,
          ok: false,
          detail: err instanceof Error ? err.message : 'Fehlende Berechtigung',
        };
      }
    };

    const capabilities = await Promise.all([
      probe('zone_read', 'Zone lesen', 'Zone:Read (geprüft)', () =>
        cfRequest(apiToken, 'GET', `/zones/${targetZone.id}`),
      ),
      probe('zone_settings', 'Security Settings / Under Attack / SSL', 'Zone Settings:Read geprüft (Edit für Toggles nötig)', () =>
        cfRequest(apiToken, 'GET', `/zones/${targetZone.id}/settings/security_level`),
      ),
      probe('access_rules', 'IP Access Rules (CrowdSec Ban-Sync)', 'Firewall Services:Read geprüft (Edit für Sync nötig)', () =>
        cfRequest(apiToken, 'GET', `/zones/${targetZone.id}/firewall/access_rules/rules?per_page=1`),
      ),
      probe('waf_rules', 'WAF Custom Rules (Free 5/Zone)', 'Zone WAF:Read (geprüft)', () =>
        cfRequest(apiToken, 'GET', `/zones/${targetZone.id}/rulesets/phases/http_request_firewall_custom/entrypoint`),
      ),
      probe('bot_fight', 'Bot Fight Mode (Free)', 'Bot Management:Read geprüft (Edit für Toggle nötig)', () =>
        cfRequest(apiToken, 'GET', `/zones/${targetZone.id}/bot_management`),
      ),
      probe('analytics', '24h Edge Analytics (GraphQL)', 'Analytics:Read (geprüft)', () =>
        this.getAnalytics24h(apiToken, targetZone.id),
      ),
    ]);

    return {
      valid: status === 'active',
      status,
      expiresOn,
      testedZone: { id: targetZone.id, name: targetZone.name },
      zones,
      capabilities,
    };
  },
};
