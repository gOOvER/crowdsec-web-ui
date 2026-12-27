import type {
  CloudflareAccessMode,
  CloudflareAccessRule,
  CloudflareAccessTarget,
  CloudflareAnalytics24h,
  CloudflareSecurityLevel,
  CloudflareWafRule,
  CloudflareZoneSecurityState,
  CloudflareZoneSummary,
} from '../../shared/cloudflare';

const CF_API_BASE = 'https://api.cloudflare.com/client/v4';
export const CROWDSEC_CF_NOTE_PREFIX = '[crowdsec-web-ui]';

export class CloudflareApiError extends Error {
  constructor(message: string, readonly status: number) {
    super(message);
  }
}

interface CfEnvelope<T> {
  success: boolean;
  errors?: Array<{ code?: number; message?: string }>;
  result: T;
}

async function cfRequest<T>(
  apiToken: string,
  method: string,
  path: string,
  body?: unknown,
): Promise<T> {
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
    return parsed.result;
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

export const cloudflareClient = {
  async listZones(apiToken: string): Promise<CloudflareZoneSummary[]> {
    const raw = await cfRequest<Array<{
      id: string;
      name: string;
      status: string;
      plan?: { name?: string };
      account?: { id?: string };
    }>>(apiToken, 'GET', '/zones?per_page=50');
    return raw.map((z) => ({
      id: z.id,
      name: z.name,
      status: z.status,
      plan: z.plan?.name ?? 'Free',
      accountId: z.account?.id ?? '',
    }));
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
    const res = await fetch(`${CF_API_BASE}/graphql`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${apiToken}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ query, variables: { zoneTag: zoneId, since } }),
    });
    const json = (await res.json()) as {
      data?: {
        viewer?: {
          zones?: Array<{
            httpRequests1hGroups?: Array<{
              sum?: { requests?: number; cachedRequests?: number; threats?: number; bytes?: number; pageViews?: number };
            }>;
          }>;
        };
      };
    };
    const groups = json?.data?.viewer?.zones?.[0]?.httpRequests1hGroups ?? [];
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
    const raw = await cfRequest<Array<{
      id: string;
      mode: CloudflareAccessMode;
      notes?: string;
      created_on?: string;
      configuration: { target: string; value: string };
    }>>(apiToken, 'GET', `/zones/${zoneId}/firewall/access_rules/rules?per_page=${perPage}`);
    return raw.map((r) => ({
      id: r.id,
      mode: r.mode,
      notes: r.notes ?? '',
      created_on: r.created_on,
      configuration: r.configuration,
      managedByCrowdsec: (r.notes ?? '').startsWith(CROWDSEC_CF_NOTE_PREFIX),
    }));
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
      managedByCrowdsec: (r.notes ?? '').startsWith(CROWDSEC_CF_NOTE_PREFIX),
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
    const [v4Res, v6Res] = await Promise.all([
      fetch('https://www.cloudflare.com/ips-v4'),
      fetch('https://www.cloudflare.com/ips-v6'),
    ]);
    const ipv4 = (await v4Res.text()).split('\n').map((s) => s.trim()).filter(Boolean);
    const ipv6 = (await v6Res.text()).split('\n').map((s) => s.trim()).filter(Boolean);
    return { ipv4, ipv6 };
  },
};
