import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  Clock3,
  Cpu,
  Laptop,
  MemoryStick,
  Network,
  RefreshCw,
  ShieldAlert
} from 'lucide-react';
import { Link } from 'react-router-dom';
import ModuleHeading from '../components/ModuleHeading';
import { api } from '../services/api';
import { connectAuthenticatedSocket } from '../services/socket';
import {
  DEFAULT_HEARTBEAT_TIMEOUT_MS,
  getAvailableTelemetryValue,
  isEndpointOnline
} from '../lib/responseEngineDashboard';

type Endpoint = {
  _id: string;
  hostName?: string;
  osName?: string;
  osVersion?: string;
  status?: string;
  isOnline?: boolean;
  heartbeatTimeoutMs?: number;
  lastHeartbeat?: string | null;
  lastTelemetrySampleAt?: string | null;
  latestTelemetry?: {
    recordedAt?: string | null;
    cpuPercent?: number | null;
    memoryUsagePercent?: number | null;
    processes?: unknown[] | null;
    networkInterfaces?: Array<{ status?: string }> | null;
  } | null;
};

type Incident = {
  _id: string;
  title?: string;
  explanation?: string;
  severity?: string;
  status?: string;
  category?: string;
  riskScore?: number;
  evidenceQuality?: string;
  matchedRules?: string[];
  evidence?: Array<{ description?: string }>;
  recommendations?: string[];
  detectedAt?: string;
  updatedAt?: string;
  device?: { _id?: string; hostName?: string } | string;
  sourceKind?: string;
};

type SecurityActivity = {
  _id?: string;
  eventId?: string;
  category?: string;
  eventType?: string;
  severity?: string;
  occurredAt?: string;
  message?: string;
  source?: string;
  sourceKind?: string;
  hostName?: string;
  device?: { _id?: string; hostName?: string } | string;
  payload?: Record<string, unknown>;
};

type Investigation = {
  _id?: string;
  threat?: { _id?: string } | string | null;
  analysisType?: string;
  status?: string;
  summary?: string;
  report?: {
    confidence?: { level?: string; score?: number };
    recommendedInvestigationSteps?: string[];
  } | null;
};

type ResponseAction = {
  _id: string;
  action: string;
  status: string;
  rationale: string;
  rollbackInstructions?: string;
  approvedAt?: string;
  executionResult?: string;
  timeoutAt?: string;
  createdAt?: string;
  device?: { _id?: string; hostName?: string } | string;
};

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null;

function getDeviceId(value: Incident['device'] | SecurityActivity['device'] | Investigation['threat'] | null | undefined): string {
  return typeof value === 'string' ? value : String(value?._id || '');
}

function formatTime(value?: string | null): string {
  if (!value) return 'Unavailable';
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? 'Unavailable' : date.toLocaleString();
}

function severityClass(severity?: string): string {
  if (severity?.toLowerCase() === 'critical' || severity?.toLowerCase() === 'high') {
    return 'border-rose-500/30 bg-rose-500/10 text-rose-300';
  }
  if (severity?.toLowerCase() === 'medium') return 'border-amber-500/30 bg-amber-500/10 text-amber-300';
  return 'border-white/10 bg-white/[0.04] text-slate-300';
}

function evidenceSummary(incident: Incident): string {
  const descriptions = (incident.evidence || [])
    .map((item) => item?.description)
    .filter((description): description is string => typeof description === 'string' && description.trim().length > 0);
  return descriptions.length ? descriptions.slice(0, 2).join(' ') : 'No evidence summary was stored.';
}

function activitySummary(event: SecurityActivity): string {
  if (event.message) return event.message;
  const payload = event.payload || {};
  const details: string[] = [];
  if (typeof payload.processName === 'string') details.push(`Process: ${payload.processName}`);
  if (isRecord(payload.remoteAddress)) {
    const ip = payload.remoteAddress.ip;
    if (typeof ip === 'string') details.push(`Remote address: ${ip}`);
  }
  if (typeof payload.destination === 'string') details.push(`Destination: ${payload.destination}`);
  if (typeof payload.failureCount === 'number') details.push(`Failures: ${payload.failureCount}`);
  if (typeof payload.changeCount === 'number') details.push(`File changes: ${payload.changeCount}`);
  return details.length ? details.join(' · ') : `${event.source || 'Endpoint sensor'} reported ${event.eventType || event.category || 'an event'}.`;
}

function StatCard({ label, value, note, icon: Icon }: {
  label: string;
  value: string | number;
  note: string;
  icon: typeof Laptop;
}) {
  return (
    <article className="rounded-xl border border-white/[0.07] bg-[#131a2b] p-5">
      <div className="flex items-center justify-between text-xs uppercase tracking-wider text-slate-400">
        <span>{label}</span><Icon size={16} />
      </div>
      <strong className="mt-3 block text-2xl text-white">{value}</strong>
      <small className="mt-1 block text-slate-500">{note}</small>
    </article>
  );
}

export default function ResponseEngine() {
  const [devices, setDevices] = useState<Endpoint[]>([]);
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [activeIncidentTotal, setActiveIncidentTotal] = useState(0);
  const [activities, setActivities] = useState<SecurityActivity[]>([]);
  const [investigations, setInvestigations] = useState<Investigation[]>([]);
  const [responseActions, setResponseActions] = useState<ResponseAction[]>([]);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState('');
  const [isLive, setIsLive] = useState(false);
  const [now, setNow] = useState(Date.now());
  const [incidentOrigin, setIncidentOrigin] = useState<'ALL' | 'LIVE' | 'DEMO'>('ALL');
  const refreshTimer = useRef<ReturnType<typeof setTimeout> | null>(null);

  const loadDashboard = useCallback(async (showSpinner = false) => {
    if (showSpinner) setRefreshing(true);
    try {
      const [deviceList, incidentResult, simulatedIncidentResult, endpointEvents, deviceEvents, historyResult, responseResult] = await Promise.all([
        api.get<Endpoint[]>('/devices'),
        api.get<{ items?: Incident[]; total?: number }>('/threats?limit=100&active=true&sourceKind=LIVE'),
        api.get<{ items?: Incident[]; total?: number }>('/threats?limit=100&active=true&sourceKind=DEMO'),
        api.get<{ items?: SecurityActivity[] }>('/threats/events?limit=100&sourceKind=LIVE'),
        api.get<SecurityActivity[]>('/devices/security-events?limit=100&sourceKind=LIVE'),
        api.get<{ items?: Investigation[] }>('/analysis/history?limit=100'),
        api.get<{ items?: ResponseAction[] }>('/responses?limit=100')
      ]);
      const realIncidents = (incidentResult.items || []).filter((item) => item.sourceKind === 'LIVE');
      const simulatedIncidents = (simulatedIncidentResult.items || []).filter((item) => item.sourceKind === 'DEMO');
      const eventMap = new Map<string, SecurityActivity>();
      [...(endpointEvents.items || []), ...(Array.isArray(deviceEvents) ? deviceEvents : [])]
        .filter((item) => item.sourceKind === 'LIVE')
        .forEach((item, index) => {
          const key = String(item._id || item.eventId || `${item.eventType}:${item.occurredAt}:${index}`);
          eventMap.set(key, item);
        });
      setDevices(Array.isArray(deviceList) ? deviceList : []);
      setIncidents([...realIncidents, ...simulatedIncidents]);
      setActiveIncidentTotal(
        typeof incidentResult.total === 'number' && Number.isInteger(incidentResult.total)
          ? incidentResult.total
          : realIncidents.length
      );
      setActivities([...eventMap.values()].sort((a, b) =>
        new Date(b.occurredAt || 0).getTime() - new Date(a.occurredAt || 0).getTime()
      ).slice(0, 100));
      setInvestigations((historyResult.items || []).filter((item) =>
        item.analysisType === 'threat-investigation' && item.threat
      ));
      setResponseActions(Array.isArray(responseResult.items) ? responseResult.items : []);
      setError('');
    } catch (requestError) {
      setError(requestError instanceof Error ? requestError.message : 'Live response data could not be loaded.');
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }, []);

  const scheduleRefresh = useCallback(() => {
    if (refreshTimer.current) clearTimeout(refreshTimer.current);
    refreshTimer.current = setTimeout(() => loadDashboard(), 250);
  }, [loadDashboard]);

  useEffect(() => {
    void loadDashboard();
    const poll = setInterval(() => loadDashboard(), 30_000);
    const clock = setInterval(() => setNow(Date.now()), 5_000);
    const socket = connectAuthenticatedSocket();
    socket.on('connect', () => setIsLive(true));
    socket.on('disconnect', () => setIsLive(false));
    socket.on('connect_error', (socketError) => {
      setIsLive(false);
      if (socketError.message.toLowerCase().includes('authentication')) {
        setError('Your live session has expired. Sign in again to continue monitoring.');
      }
    });
    socket.on('device:registered', scheduleRefresh);
    socket.on('device:online', scheduleRefresh);
    socket.on('device:offline', scheduleRefresh);
    socket.on('device:security-event', scheduleRefresh);
    socket.on('threat:detected', scheduleRefresh);
    socket.on('threat:updated', scheduleRefresh);
    socket.on('analysis:completed', scheduleRefresh);
    socket.on('response:updated', scheduleRefresh);
    socket.on('device:heartbeat', (update: { deviceId: string; lastHeartbeat: string }) => {
      setDevices((current) => current.map((device) =>
        device._id === update.deviceId ? { ...device, lastHeartbeat: update.lastHeartbeat } : device
      ));
    });
    socket.on('device:telemetry', (update: { deviceId: string; telemetry: Endpoint['latestTelemetry'] }) => {
      setDevices((current) => current.map((device) =>
        device._id === update.deviceId ? { ...device, latestTelemetry: update.telemetry } : device
      ));
    });
    return () => {
      clearInterval(poll);
      clearInterval(clock);
      if (refreshTimer.current) clearTimeout(refreshTimer.current);
      socket.disconnect();
    };
  }, [loadDashboard, scheduleRefresh]);

  const latestEventByDevice = useMemo(() => {
    const latest = new Map<string, SecurityActivity>();
    for (const activity of activities) {
      const deviceId = getDeviceId(activity.device);
      if (deviceId && !latest.has(deviceId)) latest.set(deviceId, activity);
    }
    return latest;
  }, [activities]);

  const activeIncidents = useMemo(
    () => incidentOrigin === 'ALL'
      ? incidents
      : incidents.filter((incident) => (incident.sourceKind || 'LIVE') === incidentOrigin),
    [incidentOrigin, incidents]
  );
  const onlineCount = devices.filter((device) => isEndpointOnline(device, now)).length;

  const investigationByThreat = useMemo(() => {
    const result = new Map<string, Investigation>();
    for (const investigation of investigations) {
      const threatId = getDeviceId(investigation.threat);
      if (threatId && !result.has(threatId)) result.set(threatId, investigation);
    }
    return result;
  }, [investigations]);

  const updateResponseAction = async (actionId: string, operation: 'approve' | 'cancel') => {
    setError('');
    try {
      await api.post(`/responses/${actionId}/${operation}`);
      await loadDashboard(true);
    } catch (requestError) {
      setError(requestError instanceof Error ? requestError.message : `The response action could not be ${operation}d.`);
    }
  };

  const recommendResponse = async (incident: Incident) => {
    const deviceId = getDeviceId(incident.device);
    if (!deviceId) {
      setError('A device could not be associated with this incident.');
      return;
    }
    const simulated = incident.sourceKind === 'DEMO';
    setError('');
    try {
      await api.post('/responses', {
        action: simulated ? 'notify_owner' : 'recommend_isolation',
        deviceId,
        incidentId: incident._id,
        rationale: simulated
          ? `Create an alert-only notification for the synthetic simulation incident ${incident.title || 'this incident'}. No endpoint response may execute.`
          : `Owner approval is required to isolate the endpoint associated with ${incident.title || 'this incident'}.`,
        rollbackInstructions: simulated
          ? 'No endpoint change was requested. Close or review the simulation incident only.'
          : 'Re-enable network isolation only after the owner verifies that the endpoint is safe.'
      });
      await loadDashboard(true);
    } catch (requestError) {
      setError(requestError instanceof Error ? requestError.message : 'The response recommendation could not be requested.');
    }
  };

  return (
    <div className="workspace-page">
      <ModuleHeading
        eyebrow="MONITOR / LIVE ENDPOINTS"
        title="Response"
        emphasis="engine."
        description="Owner-scoped endpoint health, stored security incidents, and recent sensor activity. No response actions are performed here."
        action={(
          <button type="button" onClick={() => loadDashboard(true)} disabled={refreshing} className="module-primary-action">
            <RefreshCw size={16} className={refreshing ? 'animate-spin' : ''} />
            {refreshing ? 'Refreshing…' : 'Refresh'}
          </button>
        )}
      />

      <div className="mb-5 flex items-center gap-2 text-xs text-slate-400" role="status">
        <span className={`h-2 w-2 rounded-full ${isLive ? 'bg-emerald-400' : 'bg-slate-500'}`} />
        {isLive ? 'Live owner channel connected' : 'Live channel reconnecting; dashboard polling remains active'}
        <span className="ml-auto">Heartbeat timeout: {devices[0]?.heartbeatTimeoutMs
          ? `${devices[0].heartbeatTimeoutMs / 1000}s`
          : `${DEFAULT_HEARTBEAT_TIMEOUT_MS / 1000}s`}</span>
      </div>

      {error && (
        <div className="mb-5 flex items-center gap-3 border border-rose-500/20 bg-rose-500/5 p-4 text-sm text-rose-200" role="alert">
          <AlertTriangle size={17} />
          <span>{error}</span>
          <button type="button" className="ml-auto underline" onClick={() => loadDashboard(true)}>Retry</button>
        </div>
      )}

      <section className="mb-8 grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4" aria-label="Live security summary">
        <StatCard label="Enrolled endpoints" value={loading ? '—' : devices.length} note="Owned and registered devices" icon={Laptop} />
        <StatCard label="Online now" value={loading ? '—' : onlineCount} note="Recent authenticated heartbeat" icon={Activity} />
        <StatCard label="Active incidents" value={loading ? '—' : activeIncidentTotal} note="Stored, unresolved detections" icon={ShieldAlert} />
        <StatCard label="Recent events" value={loading ? '—' : activities.length} note="Latest 100 stored sensor events" icon={Clock3} />
      </section>

      <section className="mb-8">
        <div className="mb-4 flex items-end justify-between">
          <div>
            <h2 className="text-lg font-semibold text-white">Enrolled endpoints</h2>
            <p className="text-sm text-slate-500">CPU, memory, processes, and interfaces are shown only when telemetry provides them.</p>
          </div>
          <Link to="/app/endpoints" className="text-sm text-emerald-300 hover:text-emerald-200">Manage endpoints</Link>
        </div>
        {loading ? <p className="py-8 text-center text-slate-500">Loading enrolled endpoints…</p> : devices.length === 0 ? (
          <div className="rounded-xl border border-dashed border-white/10 p-8 text-center">
            <Laptop className="mx-auto mb-3 text-slate-500" size={24} />
            <p className="text-white">No endpoints are enrolled.</p>
            <p className="mt-1 text-sm text-slate-500">Enroll an authorized computer to see its real telemetry here.</p>
            <Link to="/app/endpoints" className="mt-4 inline-block text-sm text-emerald-300">Open endpoint monitoring</Link>
          </div>
        ) : (
          <div className="grid gap-4 lg:grid-cols-2">
            {devices.map((device) => {
              const online = isEndpointOnline(device, now);
              const telemetry = device.latestTelemetry;
              const latestActivity = latestEventByDevice.get(device._id);
              const activeCount = activeIncidents.filter((incident) => getDeviceId(incident.device) === device._id).length;
              const processCount = Array.isArray(telemetry?.processes) ? telemetry.processes.length : null;
              const interfaces = Array.isArray(telemetry?.networkInterfaces)
                ? telemetry.networkInterfaces.filter((item) => item.status === 'up').length
                : null;
              return (
                <article key={device._id} className="rounded-xl border border-white/[0.07] bg-[#131a2b] p-5">
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <div className="flex items-center gap-3">
                      <div className="rounded-lg bg-white/[0.05] p-2.5 text-emerald-300"><Laptop size={19} /></div>
                      <div>
                        <h3 className="font-semibold text-white">{device.hostName || 'Unnamed endpoint'}</h3>
                        <p className="text-xs text-slate-500">{device.osName || 'OS unavailable'}{device.osVersion ? ` · ${device.osVersion}` : ''}</p>
                      </div>
                    </div>
                    <span className={`rounded-full border px-2.5 py-1 text-xs ${online ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300' : 'border-slate-500/30 bg-slate-500/10 text-slate-300'}`}>
                      {online ? 'Online' : 'Offline'}
                    </span>
                  </div>
                  <div className="mt-5 grid grid-cols-2 gap-3 text-sm">
                    <Metric icon={Cpu} label="CPU" value={getAvailableTelemetryValue(telemetry?.cpuPercent, '%')} />
                    <Metric icon={MemoryStick} label="Memory" value={getAvailableTelemetryValue(telemetry?.memoryUsagePercent, '%')} />
                    <Metric icon={Activity} label="Active processes" value={processCount === null ? 'Unavailable' : processCount} />
                    <Metric icon={Network} label="Active interfaces" value={interfaces === null ? 'Unavailable' : interfaces} />
                  </div>
                  <div className="mt-4 space-y-1 border-t border-white/[0.06] pt-3 text-xs text-slate-400">
                    <p>Last heartbeat: {formatTime(device.lastHeartbeat)}</p>
                    <p>Last telemetry: {formatTime(device.lastTelemetrySampleAt || telemetry?.recordedAt)}</p>
                    <p>Active incidents: {activeCount}</p>
                    <p className="truncate">Most recent event: {latestActivity?.eventType || 'None recorded'}</p>
                  </div>
                  <Link to={`/app/endpoints?device=${encodeURIComponent(device._id)}`} className="mt-4 inline-block text-sm text-emerald-300 hover:text-emerald-200">
                    View endpoint details
                  </Link>
                </article>
              );
            })}
          </div>
        )}
      </section>

      <section className="mb-8">
        <div className="mb-4 flex items-end justify-between">
          <div>
            <h2 className="text-lg font-semibold text-white">Security incidents</h2>
            <p className="text-sm text-slate-500">Evidence-backed detections and available AI investigation summaries.</p>
          </div>
          <div className="flex items-center gap-2">
            {(['ALL', 'LIVE', 'DEMO'] as const).map((origin) => (
              <button
                type="button"
                key={origin}
                onClick={() => setIncidentOrigin(origin)}
                className={`rounded-lg border px-3 py-2 text-xs ${incidentOrigin === origin ? 'border-emerald-400/40 bg-emerald-500/10 text-emerald-300' : 'border-white/10 text-slate-400'}`}
              >
                {origin === 'ALL' ? 'All' : origin === 'LIVE' ? 'Genuine' : 'SIMULATED'}
              </button>
            ))}
            <Link to="/app/threats" className="text-sm text-emerald-300 hover:text-emerald-200">Open incident center</Link>
          </div>
        </div>
        {!loading && activeIncidents.length === 0 ? (
          <div className="rounded-xl border border-dashed border-white/10 p-8 text-center text-sm text-slate-500">
            No active incidents are stored for your enrolled endpoints.
          </div>
        ) : (
          <div className="space-y-3">
            {activeIncidents.slice(0, 20).map((incident) => {
              const investigation = investigationByThreat.get(incident._id);
              const deviceName = typeof incident.device === 'object' ? incident.device?.hostName : undefined;
              const confidence = investigation?.report?.confidence;
              const recommendations = investigation?.report?.recommendedInvestigationSteps || incident.recommendations || [];
              return (
                <article key={incident._id} className="rounded-xl border border-white/[0.07] bg-[#131a2b] p-5">
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <div>
                      <h3 className="font-semibold text-white">{incident.title || 'Untitled incident'}</h3>
                      <p className="mt-1 text-sm text-slate-400">{incident.explanation || 'No description was stored.'}</p>
                    </div>
                    <div className="flex items-center gap-2">
                      {incident.sourceKind === 'DEMO' && <span className="rounded-full border border-violet-400/30 bg-violet-500/10 px-2.5 py-1 text-xs text-violet-300">SIMULATED</span>}
                      <span className={`rounded-full border px-2.5 py-1 text-xs ${severityClass(incident.severity)}`}>{incident.severity || 'Unavailable'}</span>
                    </div>
                  </div>
                  <div className="mt-4 grid gap-2 text-xs text-slate-400 sm:grid-cols-2 lg:grid-cols-4">
                    <p>Endpoint: <span className="text-slate-200">{deviceName || 'Unavailable'}</span></p>
                    <p>Status: <span className="text-slate-200">{incident.status || 'Unavailable'}</span></p>
                    <p>Rule: <span className="text-slate-200">{incident.matchedRules?.join(', ') || 'Unavailable'}</span></p>
                    <p>Confidence: <span className="text-slate-200">{confidence ? `${confidence.level} (${confidence.score}%)` : 'Unavailable'}</span></p>
                    <p>First detected: <span className="text-slate-200">{formatTime(incident.detectedAt)}</span></p>
                    <p>Last updated: <span className="text-slate-200">{formatTime(incident.updatedAt)}</span></p>
                    <p>Risk score: <span className="text-slate-200">{typeof incident.riskScore === 'number' ? `${incident.riskScore}/100` : 'Unavailable'}</span></p>
                    <p>AI investigation: <span className="text-slate-200">{investigation?.status || 'Not requested'}</span></p>
                  </div>
                  <p className="mt-3 text-sm text-slate-300"><strong className="text-slate-400">Evidence:</strong> {evidenceSummary(incident)}</p>
                  {investigation?.summary && <p className="mt-2 text-sm text-slate-300"><strong className="text-slate-400">AI summary:</strong> {investigation.summary}</p>}
                  {recommendations.length > 0 && (
                    <p className="mt-2 text-sm text-slate-400"><strong>Suggested investigation:</strong> {recommendations.slice(0, 2).join(' ')}</p>
                  )}
                  <Link to={`/app/threats?incident=${encodeURIComponent(incident._id)}`} className="mt-4 inline-block text-sm text-emerald-300 hover:text-emerald-200">
                    Review incident and evidence
                  </Link>
                  <button
                    type="button"
                    className="ml-4 text-sm text-amber-300 hover:text-amber-200"
                    onClick={() => void recommendResponse(incident)}
                  >
                    {incident.sourceKind === 'DEMO' ? 'Create alert notification (no endpoint action)' : 'Recommend isolation (approval required)'}
                  </button>
                </article>
              );
            })}
            {activeIncidents.length > 20 && <p className="text-center text-xs text-slate-500">Showing 20 of {activeIncidentTotal} active incidents.</p>}
          </div>
        )}
      </section>

      <section className="mb-8">
        <div className="mb-4">
          <h2 className="text-lg font-semibold text-white">Response history</h2>
          <p className="text-sm text-slate-500">Consequential actions remain pending until an owner approves them. This interface does not execute arbitrary commands.</p>
        </div>
        {responseActions.length === 0 ? (
          <div className="rounded-xl border border-dashed border-white/10 p-8 text-center text-sm text-slate-500">No response actions have been requested.</div>
        ) : (
          <div className="space-y-3">
            {responseActions.map((action) => {
              const deviceName = typeof action.device === 'object' ? action.device?.hostName : 'Unavailable';
              return (
                <article key={action._id} className="rounded-xl border border-white/[0.07] bg-[#131a2b] p-5">
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <div>
                      <h3 className="font-semibold text-white">{action.action.replaceAll('_', ' ')}</h3>
                      <p className="mt-1 text-sm text-slate-400">{action.rationale}</p>
                    </div>
                    <span className={`rounded-full border px-2.5 py-1 text-xs ${severityClass(action.status === 'Failed' ? 'Critical' : 'Low')}`}>{action.status}</span>
                  </div>
                  <div className="mt-3 grid gap-2 text-xs text-slate-400 sm:grid-cols-2">
                    <p>Endpoint: <span className="text-slate-200">{deviceName}</span></p>
                    <p>Requested: <span className="text-slate-200">{formatTime(action.createdAt)}</span></p>
                    {action.approvedAt && <p>Approved: <span className="text-slate-200">{formatTime(action.approvedAt)}</span></p>}
                    {action.timeoutAt && <p>Approval timeout: <span className="text-slate-200">{formatTime(action.timeoutAt)}</span></p>}
                  </div>
                  {action.rollbackInstructions && <p className="mt-3 text-xs text-slate-400"><strong>Rollback:</strong> {action.rollbackInstructions}</p>}
                  {action.executionResult && <p className="mt-2 text-xs text-slate-400"><strong>Result:</strong> {action.executionResult}</p>}
                  {action.status === 'Pending approval' && (
                    <div className="mt-4 flex gap-2">
                      <button type="button" className="rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-3 py-2 text-xs text-emerald-300" onClick={() => void updateResponseAction(action._id, 'approve')}>Approve</button>
                      <button type="button" className="rounded-lg border border-white/10 px-3 py-2 text-xs text-slate-300" onClick={() => void updateResponseAction(action._id, 'cancel')}>Cancel</button>
                    </div>
                  )}
                </article>
              );
            })}
          </div>
        )}
      </section>

      <section>
        <div className="mb-4">
          <h2 className="text-lg font-semibold text-white">Recent endpoint activity</h2>
          <p className="text-sm text-slate-500">Latest process, network, file, authentication, and system-security sensor events. Results are bounded to 100.</p>
        </div>
        {loading ? <p className="py-8 text-center text-slate-500">Loading stored activity…</p> : activities.length === 0 ? (
          <div className="rounded-xl border border-dashed border-white/10 p-8 text-center text-sm text-slate-500">No endpoint activity has been stored yet.</div>
        ) : (
          <div className="overflow-x-auto rounded-xl border border-white/[0.07] bg-[#131a2b]">
            <table className="w-full min-w-[700px] text-left text-sm">
              <thead className="border-b border-white/[0.07] text-xs uppercase tracking-wider text-slate-500">
                <tr><th className="p-4">Time</th><th className="p-4">Endpoint</th><th className="p-4">Category / event</th><th className="p-4">Evidence summary</th><th className="p-4">Severity</th></tr>
              </thead>
              <tbody>
                {activities.slice(0, 100).map((event, index) => {
                  const deviceId = getDeviceId(event.device);
                  const deviceName = typeof event.device === 'object' ? event.device?.hostName : event.hostName;
                  return (
                    <tr key={String(event._id || event.eventId || index)} className="border-b border-white/[0.04] last:border-0">
                      <td className="whitespace-nowrap p-4 text-xs text-slate-400">{formatTime(event.occurredAt)}</td>
                      <td className="p-4 text-slate-200">{deviceId ? (
                        <Link className="text-emerald-300 hover:underline" to={`/app/endpoints?device=${encodeURIComponent(deviceId)}`}>{deviceName || 'Endpoint'}</Link>
                      ) : deviceName || 'Unavailable'}</td>
                      <td className="p-4"><span className="text-slate-300">{event.category || 'system'}</span><span className="block text-xs text-slate-500">{event.eventType || 'Security event'}</span></td>
                      <td className="max-w-[360px] truncate p-4 text-xs text-slate-400">{activitySummary(event)}</td>
                      <td className="p-4"><span className={`rounded-full border px-2 py-1 text-[11px] ${severityClass(event.severity)}`}>{event.severity || 'info'}</span></td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}

function Metric({ icon: Icon, label, value }: { icon: typeof Cpu; label: string; value: string | number }) {
  return (
    <div className="flex items-center justify-between rounded-lg bg-white/[0.03] px-3 py-2">
      <span className="flex items-center gap-2 text-xs text-slate-400"><Icon size={14} />{label}</span>
      <strong className="text-sm font-medium text-slate-200">{value}</strong>
    </div>
  );
}
