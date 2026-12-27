import { useCallback, useEffect, useState } from 'react';
import {
  CheckCircle2,
  Copy,
  FileCode2,
  History,
  Package,
  Play,
  RefreshCw,
  RotateCcw,
  Save,
  Send,
  Server,
  ShieldAlert,
  Trash2,
  XCircle,
} from 'lucide-react';
import type {
  AgentHubItemType,
  AgentHubResponse,
  AgentNodeStatus,
  AgentNodeSummary,
  AgentRuleFile,
  AgentRuleKind,
  AgentSnapshotMeta,
  FleetRuleRolloutResult,
} from '../../../shared/agent';
import { apiUrl } from '../lib/basePath';
import { sessionFetch } from '../lib/sessionFetch';
import { useToast } from '../contexts/ToastContext';

type TabId = 'fleet' | 'hub' | 'rules' | 'snapshots';

const INSTALL_CMD =
  'curl -fsSL https://raw.githubusercontent.com/gOOvER/crowdsec-web-ui/main/agent/install.sh | sudo bash';

const SAMPLE_SCENARIO_YAML = `type: leaky
name: custom/proxmox-strict-bf
description: "Stricter brute-force threshold for custom services"
filter: "evt.Meta.log_type == 'ssh_failed-auth'"
groupby: evt.Meta.source_ip
capacity: 3
leakspeed: "30s"
blackhole: 5m
labels:
  remediation: true
`;

async function apiJson<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await sessionFetch(apiUrl(path), {
    ...init,
    headers: {
      ...(init?.body ? { 'Content-Type': 'application/json' } : {}),
      ...(init?.headers ?? {}),
    },
  });
  const text = await res.text();
  const data = text ? JSON.parse(text) : {};
  if (!res.ok) {
    const detail = data.detail ? ` — ${data.detail}` : '';
    throw new Error(`${data.error || `HTTP ${res.status}`}${detail}`);
  }
  return data as T;
}

export function Nodes() {
  const { addToast } = useToast();
  const [tab, setTab] = useState<TabId>('fleet');
  const [nodes, setNodes] = useState<AgentNodeSummary[]>([]);
  const [statuses, setStatuses] = useState<Record<string, AgentNodeStatus>>({});
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);

  // Per-node config drafts
  const [drafts, setDrafts] = useState<Record<string, { url: string; token: string; enabled: boolean }>>({});
  const [savingNode, setSavingNode] = useState<string | null>(null);

  // Selected node for Hub / Rules / Snapshots
  const [selectedNodeId, setSelectedNodeId] = useState<string>('');

  // Hub state
  const [hub, setHub] = useState<AgentHubResponse | null>(null);
  const [hubLoading, setHubLoading] = useState(false);
  const [hubType, setHubType] = useState<AgentHubItemType>('collections');
  const [hubInstallName, setHubInstallName] = useState('');
  const [hubBusy, setHubBusy] = useState(false);

  // Rules & Fleet rollout state
  const [rules, setRules] = useState<AgentRuleFile[]>([]);
  const [rulesLoading, setRulesLoading] = useState(false);
  const [ruleKind, setRuleKind] = useState<AgentRuleKind>('scenario');
  const [ruleFilename, setRuleFilename] = useState('custom-rule.yaml');
  const [ruleContent, setRuleContent] = useState(SAMPLE_SCENARIO_YAML);
  const [rolloutTargets, setRolloutTargets] = useState<string[]>([]);
  const [rolloutBusy, setRolloutBusy] = useState(false);
  const [rolloutResults, setRolloutResults] = useState<FleetRuleRolloutResult[] | null>(null);

  // Snapshots state
  const [snapshots, setSnapshots] = useState<AgentSnapshotMeta[]>([]);
  const [snapshotsLoading, setSnapshotsLoading] = useState(false);

  const loadFleet = useCallback(async (quiet = false) => {
    if (!quiet) setLoading(true);
    setRefreshing(true);
    try {
      const [cfgRes, statusRes] = await Promise.all([
        apiJson<{ nodes: AgentNodeSummary[] }>('/api/agents'),
        apiJson<{ nodes: AgentNodeStatus[] }>('/api/agents/fleet/status'),
      ]);
      setNodes(cfgRes.nodes);
      const statusMap: Record<string, AgentNodeStatus> = {};
      for (const s of statusRes.nodes) {
        statusMap[s.instanceId] = s;
      }
      setStatuses(statusMap);
      setDrafts((prev) => {
        const next = { ...prev };
        for (const n of cfgRes.nodes) {
          if (!next[n.instanceId]) {
            next[n.instanceId] = { url: n.url, token: '', enabled: n.enabled };
          }
        }
        return next;
      });
      const onlineIds = statusRes.nodes.filter((s) => s.online).map((s) => s.instanceId);
      setSelectedNodeId((cur) => cur || onlineIds[0] || cfgRes.nodes[0]?.instanceId || '');
      setRolloutTargets((cur) => (cur.length > 0 ? cur : onlineIds));
    } catch (error) {
      addToast({
        type: 'error',
        title: 'Fleet-Status konnte nicht geladen werden',
        message: error instanceof Error ? error.message : String(error),
      });
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }, [addToast]);

  useEffect(() => {
    void loadFleet();
  }, [loadFleet]);

  const loadHub = useCallback(async (instanceId: string) => {
    if (!instanceId) return;
    setHubLoading(true);
    try {
      const data = await apiJson<AgentHubResponse>(`/api/agents/${encodeURIComponent(instanceId)}/hub`);
      setHub(data);
    } catch (error) {
      setHub(null);
      addToast({ type: 'error', title: 'Hub-Daten nicht verfügbar', message: error instanceof Error ? error.message : String(error) });
    } finally {
      setHubLoading(false);
    }
  }, [addToast]);

  const loadRules = useCallback(async (instanceId: string) => {
    if (!instanceId) return;
    setRulesLoading(true);
    try {
      const data = await apiJson<{ rules: AgentRuleFile[] }>(`/api/agents/${encodeURIComponent(instanceId)}/rules`);
      setRules(data.rules);
    } catch (error) {
      setRules([]);
      addToast({ type: 'error', title: 'Regeln nicht verfügbar', message: error instanceof Error ? error.message : String(error) });
    } finally {
      setRulesLoading(false);
    }
  }, [addToast]);

  const loadSnapshots = useCallback(async (instanceId: string) => {
    if (!instanceId) return;
    setSnapshotsLoading(true);
    try {
      const data = await apiJson<{ snapshots: AgentSnapshotMeta[] }>(`/api/agents/${encodeURIComponent(instanceId)}/snapshots`);
      setSnapshots(data.snapshots);
    } catch (error) {
      setSnapshots([]);
      addToast({ type: 'error', title: 'Snapshots nicht verfügbar', message: error instanceof Error ? error.message : String(error) });
    } finally {
      setSnapshotsLoading(false);
    }
  }, [addToast]);

  useEffect(() => {
    if (!selectedNodeId || !statuses[selectedNodeId]?.online) return;
    if (tab === 'hub') void loadHub(selectedNodeId);
    if (tab === 'rules') void loadRules(selectedNodeId);
    if (tab === 'snapshots') void loadSnapshots(selectedNodeId);
  }, [tab, selectedNodeId, statuses, loadHub, loadRules, loadSnapshots]);

  const handleSaveNode = async (instanceId: string) => {
    const draft = drafts[instanceId];
    if (!draft) return;
    setSavingNode(instanceId);
    try {
      await apiJson(`/api/agents/${encodeURIComponent(instanceId)}`, {
        method: 'PUT',
        body: JSON.stringify({
          url: draft.url,
          ...(draft.token.trim() ? { token: draft.token.trim() } : {}),
          enabled: draft.enabled,
        }),
      });
      setDrafts((prev) => ({
        ...prev,
        [instanceId]: { ...prev[instanceId], token: '' },
      }));
      addToast({ type: 'success', title: 'Node-Agent gespeichert', message: instanceId });
      await loadFleet(true);
    } catch (error) {
      addToast({ type: 'error', title: 'Speichern fehlgeschlagen', message: error instanceof Error ? error.message : String(error) });
    } finally {
      setSavingNode(null);
    }
  };

  const handleReloadNode = async (instanceId: string) => {
    try {
      await apiJson(`/api/agents/${encodeURIComponent(instanceId)}/reload`, { method: 'POST' });
      addToast({ type: 'success', title: 'CrowdSec neu geladen', message: instanceId });
      await loadFleet(true);
    } catch (error) {
      addToast({ type: 'error', title: 'Reload fehlgeschlagen', message: error instanceof Error ? error.message : String(error) });
    }
  };

  const handleHubAction = async (action: 'update' | 'upgrade' | 'install' | 'remove', itemName?: string) => {
    if (!selectedNodeId) return;
    setHubBusy(true);
    try {
      const targetName = itemName ?? hubInstallName.trim();
      if ((action === 'install' || action === 'remove') && !targetName) {
        throw new Error('Bitte einen Hub-Item-Namen angeben');
      }
      await apiJson(`/api/agents/${encodeURIComponent(selectedNodeId)}/hub/${action}`, {
        method: 'POST',
        body: action === 'install' || action === 'remove'
          ? JSON.stringify({ type: hubType, name: targetName })
          : undefined,
      });
      addToast({ type: 'success', title: `Hub ${action} erfolgreich`, message: targetName || selectedNodeId });
      if (action === 'install') setHubInstallName('');
      await loadHub(selectedNodeId);
    } catch (error) {
      addToast({ type: 'error', title: `Hub ${action} fehlgeschlagen`, message: error instanceof Error ? error.message : String(error) });
    } finally {
      setHubBusy(false);
    }
  };

  const handleFleetRollout = async (dryRun: boolean) => {
    if (rolloutTargets.length === 0) {
      addToast({ type: 'error', title: 'Keine Ziel-Nodes gewählt', message: 'Bitte mindestens einen Online-Node auswählen.' });
      return;
    }
    setRolloutBusy(true);
    setRolloutResults(null);
    try {
      const res = await apiJson<{ results: FleetRuleRolloutResult[] }>('/api/agents/fleet/rules', {
        method: 'POST',
        body: JSON.stringify({
          kind: ruleKind,
          filename: ruleFilename,
          content: ruleContent,
          dry_run: dryRun,
          instanceIds: rolloutTargets,
        }),
      });
      setRolloutResults(res.results);
      const okCount = res.results.filter((r) => r.ok).length;
      addToast({
        type: okCount === res.results.length ? 'success' : 'warning',
        title: dryRun ? 'Trockentest (crowdsec -t) abgeschlossen' : 'Fleet-Rollout abgeschlossen',
        message: `${okCount}/${res.results.length} Nodes erfolgreich`,
      });
      if (!dryRun && selectedNodeId) {
        void loadRules(selectedNodeId);
      }
    } catch (error) {
      addToast({ type: 'error', title: 'Rollout fehlgeschlagen', message: error instanceof Error ? error.message : String(error) });
    } finally {
      setRolloutBusy(false);
    }
  };

  const handleDeleteRule = async (rule: AgentRuleFile) => {
    if (!selectedNodeId) return;
    try {
      await apiJson(`/api/agents/${encodeURIComponent(selectedNodeId)}/rules`, {
        method: 'DELETE',
        body: JSON.stringify({ kind: rule.kind, filename: rule.filename }),
      });
      addToast({ type: 'success', title: 'Regel gelöscht', message: rule.filename });
      await loadRules(selectedNodeId);
    } catch (error) {
      addToast({ type: 'error', title: 'Löschen fehlgeschlagen', message: error instanceof Error ? error.message : String(error) });
    }
  };

  const handleRestoreSnapshot = async (snapshotId: string) => {
    if (!selectedNodeId) return;
    try {
      await apiJson(
        `/api/agents/${encodeURIComponent(selectedNodeId)}/snapshots/${encodeURIComponent(snapshotId)}/restore`,
        { method: 'POST' },
      );
      addToast({ type: 'success', title: 'Snapshot wiederhergestellt', message: snapshotId });
      await loadSnapshots(selectedNodeId);
    } catch (error) {
      addToast({ type: 'error', title: 'Restore fehlgeschlagen', message: error instanceof Error ? error.message : String(error) });
    }
  };

  const onlineNodes = nodes.filter((n) => statuses[n.instanceId]?.online);
  const hubItems = hub?.[hubType] ?? [];

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="flex items-center gap-2.5 text-2xl font-bold text-gray-900 dark:text-white">
            <Server className="h-6 w-6 text-primary-500" />
            Fleet Nodes &amp; Rules
          </h1>
          <p className="mt-1 text-sm text-gray-600 dark:text-gray-400">
            Verwalte CrowdSec Node-Agents (Go-Daemon), Hub-Collections, Custom-YAML-Regeln mit Trockentest (crowdsec -t) und Snapshots.
          </p>
        </div>
        <button
          type="button"
          onClick={() => void loadFleet(true)}
          disabled={refreshing}
          className="inline-flex items-center gap-2 rounded-lg border border-gray-300 bg-white px-3.5 py-2 text-sm font-medium text-gray-700 hover:bg-gray-50 disabled:opacity-50 dark:border-gray-700 dark:bg-gray-800 dark:text-gray-200 dark:hover:bg-gray-700"
        >
          <RefreshCw className={`h-4 w-4 ${refreshing ? 'animate-spin' : ''}`} />
          Aktualisieren
        </button>
      </div>

      {/* Tabs */}
      <div className="flex flex-wrap gap-2 border-b border-gray-200 pb-3 dark:border-gray-800">
        {(
          [
            { id: 'fleet', label: `Fleet & Setup (${onlineNodes.length}/${nodes.length})`, icon: Server },
            { id: 'hub', label: 'Hub Manager (cscli)', icon: Package },
            { id: 'rules', label: 'Custom Rules & Fleet Rollout', icon: FileCode2 },
            { id: 'snapshots', label: 'Snapshots & Rollback', icon: History },
          ] as const
        ).map(({ id, label, icon: Icon }) => (
          <button
            key={id}
            type="button"
            onClick={() => setTab(id)}
            className={`inline-flex items-center gap-2 rounded-lg px-3.5 py-2 text-sm font-medium transition ${
              tab === id
                ? 'bg-primary-600 text-white shadow-sm'
                : 'bg-gray-100 text-gray-700 hover:bg-gray-200 dark:bg-gray-800 dark:text-gray-300 dark:hover:bg-gray-700'
            }`}
          >
            <Icon className="h-4 w-4" />
            {label}
          </button>
        ))}
      </div>

      {loading ? (
        <div className="rounded-xl border border-gray-200 bg-white p-8 text-center text-sm text-gray-500 dark:border-gray-800 dark:bg-gray-900">
          Lade Fleet-Nodes...
        </div>
      ) : null}

      {/* TAB 1: Fleet & Setup */}
      {!loading && tab === 'fleet' && (
        <div className="space-y-6">
          {/* Installer Card */}
          <div className="rounded-xl border border-gray-200 bg-white p-5 dark:border-gray-800 dark:bg-gray-900">
            <h2 className="text-sm font-semibold text-gray-900 dark:text-white">
              1-Klick Go-Agent Installation auf deinen CrowdSec-Servern
            </h2>
            <p className="mt-1 text-xs text-gray-600 dark:text-gray-400">
              Lädt das statische Go-Binary (<code>crowdsec-node-agent</code>), erzeugt automatisch ein sicheres Token, richtet den systemd-Dienst ein und beschränkt den Zugriff auf <code>135.125.155.72</code>.
            </p>
            <div className="mt-3 flex items-center gap-2 rounded-lg border border-gray-200 bg-gray-50 px-3 py-2 font-mono text-xs text-gray-800 dark:border-gray-700 dark:bg-gray-950 dark:text-gray-200">
              <code className="flex-1 overflow-x-auto">{INSTALL_CMD}</code>
              <button
                type="button"
                onClick={() => {
                  void navigator.clipboard.writeText(INSTALL_CMD);
                  addToast({ type: 'success', title: 'Install-Befehl kopiert' });
                }}
                className="inline-flex shrink-0 items-center gap-1 rounded border border-gray-300 bg-white px-2 py-1 text-xs font-medium text-gray-700 hover:bg-gray-100 dark:border-gray-700 dark:bg-gray-800 dark:text-gray-200"
              >
                <Copy className="h-3.5 w-3.5" />
                Kopieren
              </button>
            </div>
          </div>

          {/* Node Cards Grid */}
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
            {nodes.map((node) => {
              const status = statuses[node.instanceId];
              const draft = drafts[node.instanceId] ?? { url: node.url, token: '', enabled: node.enabled };
              return (
                <div
                  key={node.instanceId}
                  className="rounded-xl border border-gray-200 bg-white p-5 shadow-xs dark:border-gray-800 dark:bg-gray-900"
                >
                  <div className="flex items-start justify-between gap-3">
                    <div>
                      <h3 className="text-base font-semibold text-gray-900 dark:text-white">
                        {node.instanceName}
                      </h3>
                      <p className="font-mono text-xs text-gray-500">{node.instanceId}</p>
                    </div>
                    {status?.online ? (
                      <span className="inline-flex items-center gap-1 rounded-full bg-emerald-500/15 px-2.5 py-0.5 text-xs font-medium text-emerald-700 dark:text-emerald-400">
                        <CheckCircle2 className="h-3.5 w-3.5" />
                        Online ({status.latencyMs ?? 0}ms)
                      </span>
                    ) : node.url ? (
                      <span className="inline-flex items-center gap-1 rounded-full bg-red-500/15 px-2.5 py-0.5 text-xs font-medium text-red-700 dark:text-red-400">
                        <XCircle className="h-3.5 w-3.5" />
                        Offline
                      </span>
                    ) : (
                      <span className="inline-flex items-center gap-1 rounded-full bg-gray-500/15 px-2.5 py-0.5 text-xs font-medium text-gray-600 dark:text-gray-400">
                        Nicht konfiguriert
                      </span>
                    )}
                  </div>

                  {status?.online && (
                    <div className="mt-3 grid grid-cols-2 gap-2 rounded-lg bg-gray-50 p-3 text-xs dark:bg-gray-950">
                      <div>
                        <span className="text-gray-500">CrowdSec:</span>{' '}
                        <span className="font-mono font-medium text-gray-900 dark:text-gray-100">
                          {status.crowdsec_version || '—'}
                        </span>
                      </div>
                      <div>
                        <span className="text-gray-500">Agent:</span>{' '}
                        <span className="font-mono font-medium text-gray-900 dark:text-gray-100">
                          v{status.agent_version || '—'}
                        </span>
                      </div>
                      <div>
                        <span className="text-gray-500">Service:</span>{' '}
                        <span className="font-mono font-medium text-emerald-600 dark:text-emerald-400">
                          {status.services?.crowdsec ?? '—'}
                        </span>
                      </div>
                      <div>
                        <span className="text-gray-500">Bouncer:</span>{' '}
                        <span className="font-mono font-medium text-emerald-600 dark:text-emerald-400">
                          {status.services?.['crowdsec-firewall-bouncer'] ?? '—'}
                        </span>
                      </div>
                    </div>
                  )}

                  {status?.error && (
                    <p className="mt-2 rounded-md bg-red-500/10 px-3 py-1.5 text-xs text-red-700 dark:text-red-400">
                      {status.error}
                    </p>
                  )}

                  <div className="mt-4 space-y-3">
                    <div>
                      <label className="block text-xs font-medium text-gray-700 dark:text-gray-300">
                        Agent URL
                      </label>
                      <input
                        type="url"
                        value={draft.url}
                        onChange={(e) =>
                          setDrafts((prev) => ({
                            ...prev,
                            [node.instanceId]: { ...draft, url: e.target.value },
                          }))
                        }
                        placeholder="http://135.125.189.64:8095"
                        className="mt-1 w-full rounded-lg border border-gray-300 bg-white px-3 py-1.5 text-sm text-gray-900 dark:border-gray-700 dark:bg-gray-950 dark:text-gray-100"
                      />
                    </div>
                    <div>
                      <label className="block text-xs font-medium text-gray-700 dark:text-gray-300">
                        Bearer Token {node.hasToken ? '(gespeichert — leer lassen zum Beibehalten)' : ''}
                      </label>
                      <input
                        type="password"
                        autoComplete="new-password"
                        value={draft.token}
                        onChange={(e) =>
                          setDrafts((prev) => ({
                            ...prev,
                            [node.instanceId]: { ...draft, token: e.target.value },
                          }))
                        }
                        placeholder={node.hasToken ? '••••••••••••••••' : '48-Zeichen AGENT_TOKEN einfügen'}
                        className="mt-1 w-full rounded-lg border border-gray-300 bg-white px-3 py-1.5 text-sm text-gray-900 dark:border-gray-700 dark:bg-gray-950 dark:text-gray-100"
                      />
                    </div>
                    <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
                      <label className="inline-flex items-center gap-2 text-xs font-medium text-gray-700 dark:text-gray-300">
                        <input
                          type="checkbox"
                          checked={draft.enabled}
                          onChange={(e) =>
                            setDrafts((prev) => ({
                              ...prev,
                              [node.instanceId]: { ...draft, enabled: e.target.checked },
                            }))
                          }
                          className="h-4 w-4 rounded border-gray-300 text-primary-600"
                        />
                        Agent aktiv
                      </label>
                      <div className="flex items-center gap-2">
                        {status?.online && (
                          <button
                            type="button"
                            onClick={() => void handleReloadNode(node.instanceId)}
                            className="inline-flex items-center gap-1.5 rounded-lg border border-gray-300 px-3 py-1.5 text-xs font-medium text-gray-700 hover:bg-gray-50 dark:border-gray-700 dark:text-gray-200 dark:hover:bg-gray-800"
                          >
                            <RefreshCw className="h-3.5 w-3.5" />
                            Reload
                          </button>
                        )}
                        <button
                          type="button"
                          disabled={savingNode === node.instanceId}
                          onClick={() => void handleSaveNode(node.instanceId)}
                          className="inline-flex items-center gap-1.5 rounded-lg bg-primary-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-primary-700 disabled:opacity-50"
                        >
                          <Save className="h-3.5 w-3.5" />
                          Speichern
                        </button>
                      </div>
                    </div>
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      )}

      {/* Node Selector Bar for Hub / Rules / Snapshots */}
      {!loading && tab !== 'fleet' && (
        <div className="flex flex-wrap items-center gap-3 rounded-xl border border-gray-200 bg-white px-4 py-3 dark:border-gray-800 dark:bg-gray-900">
          <label className="text-xs font-semibold uppercase tracking-wider text-gray-500">
            Aktiver Node:
          </label>
          <select
            value={selectedNodeId}
            onChange={(e) => setSelectedNodeId(e.target.value)}
            className="rounded-lg border border-gray-300 bg-white px-3 py-1.5 text-sm text-gray-900 dark:border-gray-700 dark:bg-gray-950 dark:text-gray-100"
          >
            {nodes.map((n) => (
              <option key={n.instanceId} value={n.instanceId}>
                {n.instanceName} {statuses[n.instanceId]?.online ? '(Online)' : '(Offline)'}
              </option>
            ))}
          </select>
        </div>
      )}

      {/* TAB 2: Hub Manager */}
      {!loading && tab === 'hub' && (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-gray-200 bg-white p-4 dark:border-gray-800 dark:bg-gray-900">
            <div className="flex flex-wrap items-center gap-2">
              <select
                value={hubType}
                onChange={(e) => setHubType(e.target.value as AgentHubItemType)}
                className="rounded-lg border border-gray-300 bg-white px-3 py-1.5 text-sm dark:border-gray-700 dark:bg-gray-950"
              >
                <option value="collections">Collections</option>
                <option value="scenarios">Scenarios</option>
                <option value="parsers">Parsers</option>
                <option value="postoverflows">Postoverflows</option>
              </select>
              <input
                type="text"
                value={hubInstallName}
                onChange={(e) => setHubInstallName(e.target.value)}
                placeholder="z. B. crowdsecurity/nginx oder fulljackz/proxmox"
                className="w-72 rounded-lg border border-gray-300 bg-white px-3 py-1.5 text-sm dark:border-gray-700 dark:bg-gray-950"
              />
              <button
                type="button"
                disabled={hubBusy || !statuses[selectedNodeId]?.online}
                onClick={() => void handleHubAction('install')}
                className="rounded-lg bg-primary-600 px-3.5 py-1.5 text-sm font-semibold text-white hover:bg-primary-700 disabled:opacity-50"
              >
                Installieren
              </button>
            </div>
            <div className="flex items-center gap-2">
              <button
                type="button"
                disabled={hubBusy || !statuses[selectedNodeId]?.online}
                onClick={() => void handleHubAction('update')}
                className="rounded-lg border border-gray-300 px-3 py-1.5 text-xs font-medium hover:bg-gray-50 disabled:opacity-50 dark:border-gray-700 dark:hover:bg-gray-800"
              >
                Hub Update
              </button>
              <button
                type="button"
                disabled={hubBusy || !statuses[selectedNodeId]?.online}
                onClick={() => void handleHubAction('upgrade')}
                className="rounded-lg border border-gray-300 px-3 py-1.5 text-xs font-medium hover:bg-gray-50 disabled:opacity-50 dark:border-gray-700 dark:hover:bg-gray-800"
              >
                Hub Upgrade
              </button>
            </div>
          </div>

          <div className="overflow-hidden rounded-xl border border-gray-200 bg-white dark:border-gray-800 dark:bg-gray-900">
            {hubLoading ? (
              <p className="p-6 text-center text-sm text-gray-500">Lade Hub-Items...</p>
            ) : hubItems.length === 0 ? (
              <p className="p-6 text-center text-sm text-gray-500">Keine Hub-Items gefunden (ist der Node-Agent online?).</p>
            ) : (
              <table className="w-full text-left text-sm">
                <thead className="border-b border-gray-200 bg-gray-50 text-xs uppercase text-gray-500 dark:border-gray-800 dark:bg-gray-950">
                  <tr>
                    <th className="px-4 py-3">Name</th>
                    <th className="px-4 py-3">Status</th>
                    <th className="px-4 py-3">Version</th>
                    <th className="px-4 py-3 text-right">Aktion</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-gray-200 dark:divide-gray-800">
                  {hubItems.map((item) => (
                    <tr key={item.name}>
                      <td className="px-4 py-2.5 font-mono text-xs font-medium text-gray-900 dark:text-gray-100">
                        {item.name}
                      </td>
                      <td className="px-4 py-2.5 text-xs text-gray-600 dark:text-gray-400">
                        {item.status || 'enabled'}
                      </td>
                      <td className="px-4 py-2.5 font-mono text-xs text-gray-600 dark:text-gray-400">
                        {item.local_version || item.version || '—'}
                      </td>
                      <td className="px-4 py-2.5 text-right">
                        <button
                          type="button"
                          disabled={hubBusy}
                          onClick={() => void handleHubAction('remove', item.name)}
                          className="inline-flex items-center gap-1 rounded px-2 py-1 text-xs font-medium text-red-600 hover:bg-red-500/10 dark:text-red-400"
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                          Entfernen
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </div>
      )}

      {/* TAB 3: Custom Rules & Fleet Rollout */}
      {!loading && tab === 'rules' && (
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
          <div className="space-y-4 lg:col-span-5">
            <div className="rounded-xl border border-gray-200 bg-white p-4 dark:border-gray-800 dark:bg-gray-900">
              <h2 className="text-sm font-semibold text-gray-900 dark:text-white">
                Installierte Custom-Regeln ({selectedNodeId})
              </h2>
              {rulesLoading ? (
                <p className="mt-3 text-xs text-gray-500">Lade Regeln...</p>
              ) : rules.length === 0 ? (
                <p className="mt-3 text-xs text-gray-500">Noch keine custom-*.yaml Regeln auf diesem Node.</p>
              ) : (
                <ul className="mt-3 divide-y divide-gray-200 dark:divide-gray-800">
                  {rules.map((r) => (
                    <li key={`${r.kind}:${r.filename}`} className="flex items-center justify-between gap-2 py-2">
                      <button
                        type="button"
                        onClick={() => {
                          setRuleKind(r.kind);
                          setRuleFilename(r.filename);
                          setRuleContent(r.content);
                        }}
                        className="min-w-0 flex-1 text-left"
                      >
                        <p className="truncate font-mono text-xs font-semibold text-gray-900 dark:text-gray-100">
                          {r.filename}
                        </p>
                        <p className="text-[11px] text-gray-500">{r.kind}</p>
                      </button>
                      <button
                        type="button"
                        onClick={() => void handleDeleteRule(r)}
                        className="rounded p-1.5 text-red-600 hover:bg-red-500/10 dark:text-red-400"
                        title="Regel löschen"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </div>

          <div className="space-y-4 lg:col-span-7">
            <div className="rounded-xl border border-gray-200 bg-white p-5 dark:border-gray-800 dark:bg-gray-900 space-y-4">
              <h2 className="flex items-center gap-2 text-sm font-semibold text-gray-900 dark:text-white">
                <ShieldAlert className="h-4 w-4 text-primary-500" />
                Regel-Editor &amp; 1-Klick Fleet-Rollout
              </h2>
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <div>
                  <label className="block text-xs font-medium text-gray-700 dark:text-gray-300">Typ</label>
                  <select
                    value={ruleKind}
                    onChange={(e) => setRuleKind(e.target.value as AgentRuleKind)}
                    className="mt-1 w-full rounded-lg border border-gray-300 bg-white px-3 py-2 text-sm dark:border-gray-700 dark:bg-gray-950"
                  >
                    <option value="scenario">Scenario (/etc/crowdsec/scenarios/)</option>
                    <option value="parser">Parser (/etc/crowdsec/parsers/s02-enrich/)</option>
                    <option value="postoverflow">Postoverflow / Whitelist</option>
                    <option value="acquisition">Acquisition (/etc/crowdsec/acquis.d/)</option>
                  </select>
                </div>
                <div>
                  <label className="block text-xs font-medium text-gray-700 dark:text-gray-300">Dateiname (custom-*.yaml)</label>
                  <input
                    type="text"
                    value={ruleFilename}
                    onChange={(e) => setRuleFilename(e.target.value)}
                    placeholder="custom-my-rule.yaml"
                    className="mt-1 w-full rounded-lg border border-gray-300 bg-white px-3 py-2 font-mono text-sm dark:border-gray-700 dark:bg-gray-950"
                  />
                </div>
              </div>

              <div>
                <label className="block text-xs font-medium text-gray-700 dark:text-gray-300">YAML-Inhalt</label>
                <textarea
                  rows={12}
                  value={ruleContent}
                  onChange={(e) => setRuleContent(e.target.value)}
                  className="mt-1 w-full rounded-lg border border-gray-300 bg-gray-50 p-3 font-mono text-xs text-gray-900 dark:border-gray-700 dark:bg-gray-950 dark:text-gray-100"
                />
              </div>

              <div>
                <label className="block text-xs font-medium text-gray-700 dark:text-gray-300">
                  Ziel-Server für Trockentest / Rollout
                </label>
                <div className="mt-2 flex flex-wrap gap-2">
                  {onlineNodes.map((n) => {
                    const checked = rolloutTargets.includes(n.instanceId);
                    return (
                      <label
                        key={n.instanceId}
                        className="inline-flex items-center gap-1.5 rounded-lg border border-gray-200 bg-gray-50 px-2.5 py-1.5 text-xs dark:border-gray-700 dark:bg-gray-950"
                      >
                        <input
                          type="checkbox"
                          checked={checked}
                          onChange={(e) => {
                            setRolloutTargets((prev) =>
                              e.target.checked
                                ? [...prev, n.instanceId]
                                : prev.filter((id) => id !== n.instanceId),
                            );
                          }}
                        />
                        {n.instanceName}
                      </label>
                    );
                  })}
                  {onlineNodes.length === 0 && (
                    <span className="text-xs text-gray-500">Keine Online-Nodes verfügbar.</span>
                  )}
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-2 pt-1">
                <button
                  type="button"
                  disabled={rolloutBusy || rolloutTargets.length === 0}
                  onClick={() => void handleFleetRollout(true)}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-gray-300 px-3.5 py-2 text-sm font-medium text-gray-700 hover:bg-gray-50 disabled:opacity-50 dark:border-gray-700 dark:text-gray-200 dark:hover:bg-gray-800"
                >
                  <Play className="h-4 w-4" />
                  Trockentest (crowdsec -t)
                </button>
                <button
                  type="button"
                  disabled={rolloutBusy || rolloutTargets.length === 0}
                  onClick={() => void handleFleetRollout(false)}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-primary-600 px-4 py-2 text-sm font-semibold text-white hover:bg-primary-700 disabled:opacity-50"
                >
                  <Send className="h-4 w-4" />
                  Auf {rolloutTargets.length} Server ausrollen
                </button>
              </div>

              {rolloutResults && (
                <div className="space-y-2 border-t border-gray-200 pt-3 dark:border-gray-800">
                  {rolloutResults.map((r) => (
                    <div
                      key={r.instanceId}
                      className={`rounded-lg border px-3 py-2 text-xs ${
                        r.ok
                          ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
                          : 'border-red-500/30 bg-red-500/10 text-red-700 dark:text-red-300'
                      }`}
                    >
                      <div className="font-semibold">
                        {r.instanceName}: {r.ok ? (r.dry_run ? 'Trockentest OK' : 'Ausgerollt & neu geladen') : r.error}
                      </div>
                      {r.detail && <pre className="mt-1 whitespace-pre-wrap font-mono text-[11px]">{r.detail}</pre>}
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {/* TAB 4: Snapshots & Rollback */}
      {!loading && tab === 'snapshots' && (
        <div className="overflow-hidden rounded-xl border border-gray-200 bg-white dark:border-gray-800 dark:bg-gray-900">
          {snapshotsLoading ? (
            <p className="p-6 text-center text-sm text-gray-500">Lade Snapshots...</p>
          ) : snapshots.length === 0 ? (
            <p className="p-6 text-center text-sm text-gray-500">Noch keine Snapshots vorhanden.</p>
          ) : (
            <table className="w-full text-left text-sm">
              <thead className="border-b border-gray-200 bg-gray-50 text-xs uppercase text-gray-500 dark:border-gray-800 dark:bg-gray-950">
                <tr>
                  <th className="px-4 py-3">Zeitpunkt</th>
                  <th className="px-4 py-3">Typ</th>
                  <th className="px-4 py-3">Datei</th>
                  <th className="px-4 py-3 text-right">Rollback</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-gray-200 dark:divide-gray-800">
                {snapshots.map((s) => (
                  <tr key={s.id}>
                    <td className="px-4 py-2.5 font-mono text-xs text-gray-600 dark:text-gray-400">
                      {new Date(s.created_at).toLocaleString()}
                    </td>
                    <td className="px-4 py-2.5 text-xs">{s.kind}</td>
                    <td className="px-4 py-2.5 font-mono text-xs font-medium">{s.filename}</td>
                    <td className="px-4 py-2.5 text-right">
                      <button
                        type="button"
                        onClick={() => void handleRestoreSnapshot(s.id)}
                        className="inline-flex items-center gap-1 rounded-lg border border-gray-300 px-2.5 py-1 text-xs font-medium hover:bg-gray-50 dark:border-gray-700 dark:hover:bg-gray-800"
                      >
                        <RotateCcw className="h-3.5 w-3.5" />
                        Wiederherstellen
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      )}
    </div>
  );
}
