import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  FlaskConical,
  Laptop,
  RefreshCw,
  ShieldAlert,
  Square,
  Trash2
} from 'lucide-react';
import ModuleHeading from '../components/ModuleHeading';
import { api } from '../services/api';
import { connectAuthenticatedSocket } from '../services/socket';

type Technique = {
  techniqueId: string;
  techniqueName: string;
  tactic: 'Discovery' | 'Persistence';
  description: string;
  coverage: string;
  simulatedActivity: string;
};

type Scenario = {
  id: string;
  name: string;
  description: string;
  techniqueIds: string[];
};

type Device = {
  _id: string;
  hostName: string;
  osName: string;
  osVersion: string;
  status?: string;
  isOnline?: boolean;
  lastHeartbeat?: string;
  revokedAt?: string | null;
};

type Report = {
  simulationOverview: {
    simulationId: string;
    simulationName: string;
    selectedDevice: string;
    deviceId: string;
    operatingSystem: string;
    startTime: string;
    endTime: string;
    durationMs: number;
    simulationStatus: string;
    techniquesSimulated: number;
    eventsGenerated: number;
    detectionsGenerated: number;
  };
  attackScenarioDetails: Array<{
    techniqueId: string;
    techniqueName: string;
    tactic: string;
    description: string;
    simulatedActivity: string;
    eventTimestamp: string | null;
    targetDevice: string;
    actualDetection: boolean;
  }>;
  detectionAnalysis: Array<{
    detectionId: string;
    threatName: string;
    techniqueId: string;
    severity: string;
    riskScore: number;
    confidenceScore: number;
    detectionMethod: string;
    detectionRule: string;
    supportingSyntheticEvidence: unknown[];
    detectionExplanation: string;
    detectionTimestamp: string;
  }>;
  securityImpactAssessment: {
    syntheticScenarioOnly: boolean;
    actualCompromise: boolean;
    description: string;
    representedRisk: string;
    relevantControls: string[];
    detectionSucceeded: boolean;
    detectionGaps: string[];
  };
  recommendedActions: string[];
  finalSummary: {
    status: string;
    techniquesSimulated: string[];
    techniquesDetected: string[];
    detectionCoverage: string;
    detectionGaps: string[];
    overallAssessment: string;
  };
  severityDistribution: Record<string, number>;
};

type Session = {
  _id: string;
  simulationId: string;
  name: string;
  status: 'running' | 'completed' | 'stopped' | 'failed';
  progress: number;
  startedAt: string;
  endedAt?: string;
  durationMs: number;
  eventsGenerated: number;
  detectionsGenerated: number;
  device: Device | string;
  selectedTechniques: Array<{ techniqueId: string; techniqueName: string; tactic: string; detected: boolean }>;
  report?: Report;
};

function formatDate(value?: string | null) {
  if (!value) return 'Unavailable';
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? 'Unavailable' : date.toLocaleString();
}

function formatDuration(durationMs?: number) {
  if (!Number.isFinite(durationMs) || !durationMs) return '0 ms';
  if (durationMs < 1000) return `${durationMs} ms`;
  return `${(durationMs / 1000).toFixed(1)} s`;
}

function SeverityBadge({ severity }: { severity: string }) {
  const classes = severity === 'High' || severity === 'Critical'
    ? 'border-rose-500/30 bg-rose-500/10 text-rose-300'
    : severity === 'Medium'
      ? 'border-amber-500/30 bg-amber-500/10 text-amber-300'
      : 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300';
  return <span className={`rounded border px-2 py-1 text-[11px] ${classes}`}>{severity}</span>;
}

export default function AttackSimulation() {
  const [devices, setDevices] = useState<Device[]>([]);
  const [techniques, setTechniques] = useState<Technique[]>([]);
  const [scenarios, setScenarios] = useState<Scenario[]>([]);
  const [history, setHistory] = useState<Session[]>([]);
  const [selectedDeviceId, setSelectedDeviceId] = useState('');
  const [selectedTechniqueIds, setSelectedTechniqueIds] = useState<string[]>([]);
  const [selectedScenarioId, setSelectedScenarioId] = useState('');
  const [confirmed, setConfirmed] = useState(false);
  const [activeSession, setActiveSession] = useState<Session | null>(null);
  const [openReportId, setOpenReportId] = useState('');
  const [loading, setLoading] = useState(true);
  const [starting, setStarting] = useState(false);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');

  const loadData = useCallback(async () => {
    try {
      const [deviceList, metadata, historyResult] = await Promise.all([
        api.get<Device[]>('/devices'),
        api.get<{ techniques: Technique[]; scenarios: Scenario[] }>('/simulations/techniques'),
        api.get<{ items: Session[] }>('/simulations/history?limit=50')
      ]);
      setDevices(Array.isArray(deviceList) ? deviceList.filter((device) =>
        !device.revokedAt && /windows/i.test(`${device.osName || ''} ${device.osVersion || ''}`)
      ) : []);
      setTechniques(metadata?.techniques || []);
      setScenarios(metadata?.scenarios || []);
      setHistory(historyResult?.items || []);
      setError('');
    } catch (requestError) {
      setError(requestError instanceof Error ? requestError.message : 'Simulation data could not be loaded.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadData();
    const socket = connectAuthenticatedSocket();
    const refresh = () => void loadData();
    socket.on('simulation:started', refresh);
    socket.on('simulation:progress', refresh);
    socket.on('simulation:detection', refresh);
    socket.on('simulation:completed', (update: { simulationId: string }) => {
      setOpenReportId(update.simulationId);
      void loadData();
    });
    socket.on('simulation:deleted', refresh);
    socket.on('simulation:stopped', refresh);
    return () => socket.disconnect();
  }, [loadData]);

  const selectedDevice = devices.find((device) => device._id === selectedDeviceId);

  const discoveryTechniques = useMemo(
    () => techniques.filter((technique) => technique.tactic === 'Discovery'),
    [techniques]
  );
  const persistenceTechniques = useMemo(
    () => techniques.filter((technique) => technique.tactic === 'Persistence'),
    [techniques]
  );

  const applyScenario = (scenarioId: string) => {
    setSelectedScenarioId(scenarioId);
    const scenario = scenarios.find((item) => item.id === scenarioId);
    setSelectedTechniqueIds(scenario ? scenario.techniqueIds : []);
  };

  const toggleTechnique = (techniqueId: string) => {
    setSelectedScenarioId('');
    setSelectedTechniqueIds((current) => current.includes(techniqueId)
      ? current.filter((id) => id !== techniqueId)
      : [...current, techniqueId]);
  };

  const startSimulation = async () => {
    if (!selectedDeviceId || selectedTechniqueIds.length === 0) {
      setError('Select an owned enrolled device and at least one technique.');
      return;
    }
    if (!confirmed) {
      setError('Confirm that this run will create synthetic activity only.');
      return;
    }
    setStarting(true);
    setError('');
    setNotice('');
    try {
      const session = await api.post<Session>('/simulations', {
        confirm: true,
        deviceId: selectedDeviceId,
        techniqueIds: selectedTechniqueIds,
        scenarioId: selectedScenarioId || undefined,
        name: 'MITRE ATT&CK Synthetic Simulation'
      });
      setActiveSession(session);
      setOpenReportId(session.simulationId);
      setConfirmed(false);
      setNotice(`Synthetic simulation completed: ${session.detectionsGenerated} of ${session.selectedTechniques.length} techniques detected.`);
      await loadData();
    } catch (requestError) {
      setError(requestError instanceof Error ? requestError.message : 'The simulation could not be started.');
    } finally {
      setStarting(false);
    }
  };

  const stopSimulation = async () => {
    if (!activeSession || activeSession.status !== 'running') return;
    try {
      await api.post(`/simulations/${activeSession.simulationId}/stop`);
      setNotice('Simulation stopped. No endpoint action or attack command was executed.');
      await loadData();
    } catch (requestError) {
      setError(requestError instanceof Error ? requestError.message : 'The simulation could not be stopped.');
    }
  };

  const deleteHistory = async (simulationId: string) => {
    try {
      await api.delete(`/simulations/${simulationId}`);
      if (openReportId === simulationId) setOpenReportId('');
      setNotice('Synthetic simulation history and its synthetic records were deleted.');
      await loadData();
    } catch (requestError) {
      setError(requestError instanceof Error ? requestError.message : 'Simulation history could not be deleted.');
    }
  };

  const openReport = (session: Session) => {
    setActiveSession(session);
    setOpenReportId(openReportId === session.simulationId ? '' : session.simulationId);
  };

  const report = activeSession?.report || history.find((item) => item.simulationId === openReportId)?.report;

  return (
    <div className="workspace-page">
      <ModuleHeading
        eyebrow="PROTECT / CONTROLLED TESTING"
        title="Attack"
        emphasis="simulation."
        description="Run database-only synthetic ATT&CK detections against a selected enrolled device. No commands, persistence changes, or remote discovery are performed."
        action={(
          <button type="button" onClick={() => void loadData()} className="module-primary-action">
            <RefreshCw size={16} /> Refresh
          </button>
        )}
      />

      {error && <div role="alert" className="mb-5 rounded-lg border border-rose-500/30 bg-rose-500/10 p-4 text-sm text-rose-200">{error}</div>}
      {notice && <div role="status" className="mb-5 flex items-center gap-2 rounded-lg border border-emerald-500/30 bg-emerald-500/10 p-4 text-sm text-emerald-200"><CheckCircle2 size={16} />{notice}</div>}

      <section className="mb-8 rounded-xl border border-white/[0.08] bg-[#131a2b] p-5">
        <div className="mb-4 flex items-center gap-2"><Laptop size={17} className="text-emerald-300" /><h2 className="text-lg font-semibold text-white">Select target device</h2></div>
        {loading ? (
          <p className="text-sm text-slate-500">Loading owned devices…</p>
        ) : devices.length === 0 ? (
          <p className="text-sm text-slate-500">No active enrolled devices are owned by this account.</p>
        ) : (
          <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
            {devices.map((device) => (
              <button
                type="button"
                key={device._id}
                onClick={() => setSelectedDeviceId(device._id)}
                className={`rounded-lg border p-4 text-left ${selectedDeviceId === device._id ? 'border-emerald-400/50 bg-emerald-500/10' : 'border-white/[0.07] bg-white/[0.02]'}`}
              >
                <div className="flex items-start justify-between gap-2">
                  <div><strong className="text-sm text-white">{device.hostName}</strong><p className="mt-1 text-xs text-slate-500">{device._id}</p></div>
                  <span className={`rounded-full border px-2 py-1 text-[10px] ${device.isOnline || device.status === 'online' ? 'border-emerald-500/30 text-emerald-300' : 'border-slate-500/30 text-slate-400'}`}>
                    {device.isOnline || device.status === 'online' ? 'ONLINE' : 'OFFLINE'}
                  </span>
                </div>
                <p className="mt-3 text-xs text-slate-400">{device.osName} {device.osVersion}</p>
                <p className="mt-1 text-xs text-slate-500">Agent heartbeat: {formatDate(device.lastHeartbeat)}</p>
              </button>
            ))}
          </div>
        )}
      </section>

      <section className="mb-8 rounded-xl border border-white/[0.08] bg-[#131a2b] p-5">
        <div className="mb-4">
          <h2 className="text-lg font-semibold text-white">Choose predefined scenario or techniques</h2>
          <p className="mt-1 text-sm text-slate-500">Selecting a scenario replaces the individual selection with that scenario's techniques.</p>
        </div>
        <div className="mb-5 grid gap-3 md:grid-cols-3">
          {scenarios.map((scenario) => (
            <button
              type="button"
              key={scenario.id}
              onClick={() => applyScenario(scenario.id)}
              className={`rounded-lg border p-4 text-left ${selectedScenarioId === scenario.id ? 'border-violet-400/50 bg-violet-500/10' : 'border-white/[0.07] bg-white/[0.02]'}`}
            >
              <strong className="text-sm text-white">{scenario.name}</strong>
              <p className="mt-2 text-xs text-slate-400">{scenario.description}</p>
              <span className="mt-3 block text-[11px] text-violet-300">{scenario.techniqueIds.join(' · ')}</span>
            </button>
          ))}
        </div>

        {([
          ['Discovery', discoveryTechniques],
          ['Persistence', persistenceTechniques]
        ] as Array<[string, Technique[]]>).map(([tactic, items]) => (
          <div key={tactic} className="mb-5 last:mb-0">
            <h3 className="mb-3 text-xs font-semibold uppercase tracking-wider text-slate-400">{tactic} techniques</h3>
            <div className="grid gap-3 md:grid-cols-2">
              {items.map((technique) => (
                <label key={technique.techniqueId} className={`cursor-pointer rounded-lg border p-4 ${selectedTechniqueIds.includes(technique.techniqueId) ? 'border-emerald-400/40 bg-emerald-500/[0.07]' : 'border-white/[0.07] bg-white/[0.02]'}`}>
                  <input type="checkbox" checked={selectedTechniqueIds.includes(technique.techniqueId)} onChange={() => toggleTechnique(technique.techniqueId)} className="mr-3" />
                  <strong className="text-emerald-300">{technique.techniqueId}</strong>
                  <span className="ml-2 text-sm text-white">{technique.techniqueName}</span>
                  <p className="mt-2 text-xs text-slate-400">{technique.description || technique.coverage}</p>
                  <small className="mt-2 block text-[11px] text-slate-500">Synthetic only · {technique.tactic}</small>
                </label>
              ))}
            </div>
          </div>
        ))}
      </section>

      <section className="mb-8 rounded-xl border border-violet-400/20 bg-[#131a2b] p-5">
        <div className="flex flex-col gap-4 lg:flex-row lg:items-end">
          <div className="flex-1">
            <p className="text-xs uppercase tracking-widest text-violet-300">Selected run</p>
            <p className="mt-2 text-sm text-slate-300">Device: <strong>{selectedDevice?.hostName || 'None selected'}</strong></p>
            <p className="mt-1 text-sm text-slate-300">Techniques: <strong>{selectedTechniqueIds.join(', ') || 'None selected'}</strong></p>
          </div>
          <label className="flex items-start gap-2 text-xs text-slate-400 lg:max-w-md">
            <input type="checkbox" checked={confirmed} onChange={(event) => setConfirmed(event.target.checked)} />
            I confirm synthetic event generation only. No Windows commands, persistence changes, or remote discovery will occur.
          </label>
          <div className="flex gap-2">
            {activeSession?.status === 'running' && (
              <button type="button" onClick={() => void stopSimulation()} className="rounded-lg border border-rose-500/30 px-4 py-3 text-sm text-rose-300"><Square size={14} className="mr-2 inline" />Stop</button>
            )}
            <button type="button" onClick={() => void startSimulation()} disabled={starting || !selectedDeviceId || selectedTechniqueIds.length === 0 || !confirmed} className="rounded-lg border border-violet-400/30 bg-violet-500/10 px-5 py-3 text-sm text-violet-200 disabled:cursor-not-allowed disabled:opacity-40">
              <FlaskConical size={15} className="mr-2 inline" />{starting ? 'Generating…' : 'Start simulation'}
            </button>
          </div>
        </div>
      </section>

      {report && (
        <section className="mb-8 rounded-xl border border-emerald-400/20 bg-[#131a2b] p-5">
          <div className="mb-4 flex items-center justify-between gap-3">
            <div>
              <p className="text-xs uppercase tracking-widest text-emerald-300">SIMULATED REPORT</p>
              <h2 className="mt-1 text-lg font-semibold text-white">{report.simulationOverview.simulationName}</h2>
            </div>
            <SeverityBadge severity={report.finalSummary.detectionGaps.length ? 'Medium' : 'Low'} />
          </div>
          <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
            {[
              ['Simulation ID', report.simulationOverview.simulationId],
              ['Selected device', `${report.simulationOverview.selectedDevice} · ${report.simulationOverview.deviceId}`],
              ['Operating system', report.simulationOverview.operatingSystem],
              ['Status', report.simulationOverview.simulationStatus],
              ['Duration', formatDuration(report.simulationOverview.durationMs)],
              ['Techniques', `${report.simulationOverview.techniquesSimulated}`],
              ['Synthetic events', `${report.simulationOverview.eventsGenerated}`],
              ['Detections', `${report.simulationOverview.detectionsGenerated}`]
            ].map(([label, value]) => (
              <div key={label} className="rounded-lg bg-white/[0.03] p-3"><small className="block text-slate-500">{label}</small><strong className="mt-1 block text-sm text-slate-200">{value}</strong></div>
            ))}
          </div>
          <div className="mt-5 grid gap-5 lg:grid-cols-2">
            <div>
              <h3 className="text-sm font-semibold text-white">Attack scenario details</h3>
              <div className="mt-3 space-y-2">
                {report.attackScenarioDetails.map((item) => (
                  <article key={item.techniqueId} className="rounded-lg border border-white/[0.06] p-3">
                    <div className="flex items-center justify-between"><strong className="text-emerald-300">{item.techniqueId}</strong><SeverityBadge severity={item.actualDetection ? 'Low' : 'Medium'} /></div>
                    <p className="mt-1 text-sm text-white">{item.techniqueName}</p>
                    <p className="mt-1 text-xs text-slate-400">{item.tactic} · {item.simulatedActivity}</p>
                    <p className="mt-2 text-xs text-slate-500">{item.actualDetection ? 'Synthetic detection produced.' : 'No synthetic detection produced.'}</p>
                  </article>
                ))}
              </div>
            </div>
            <div>
              <h3 className="text-sm font-semibold text-white">Detection analysis</h3>
              {report.detectionAnalysis.length === 0 ? (
                <p className="mt-3 text-sm text-slate-500">No synthetic detections were generated.</p>
              ) : (
                <div className="mt-3 space-y-2">
                  {report.detectionAnalysis.map((detection) => (
                    <article key={detection.detectionId} className="rounded-lg border border-white/[0.06] p-3">
                      <div className="flex items-center justify-between"><strong className="text-sm text-white">{detection.threatName}</strong><SeverityBadge severity={detection.severity} /></div>
                      <p className="mt-2 text-xs text-slate-400">Risk {detection.riskScore}/100 · Confidence {detection.confidenceScore}% · {detection.detectionRule}</p>
                      <p className="mt-2 text-xs text-slate-400">{detection.detectionExplanation}</p>
                    </article>
                  ))}
                </div>
              )}
            </div>
          </div>
          <div className="mt-5 grid gap-4 lg:grid-cols-2">
            <article className="rounded-lg border border-amber-500/20 bg-amber-500/[0.04] p-4">
              <h3 className="text-sm font-semibold text-amber-200">Synthetic security impact assessment</h3>
              <p className="mt-2 text-xs text-slate-400">{report.securityImpactAssessment.description}</p>
              <p className="mt-2 text-xs text-slate-400"><strong>Potential real risk:</strong> {report.securityImpactAssessment.representedRisk}</p>
            </article>
            <article className="rounded-lg border border-white/[0.06] p-4">
              <h3 className="text-sm font-semibold text-white">Recommended defensive actions</h3>
              <ul className="mt-2 list-disc space-y-1 pl-5 text-xs text-slate-400">
                {report.recommendedActions.map((action) => <li key={action}>{action}</li>)}
              </ul>
            </article>
          </div>
          <div className="mt-5 rounded-lg border border-emerald-500/20 bg-emerald-500/[0.04] p-4">
            <h3 className="text-sm font-semibold text-emerald-200">Final simulation summary</h3>
            <p className="mt-2 text-sm text-slate-300">{report.finalSummary.overallAssessment}</p>
            <p className="mt-2 text-xs text-slate-400">Detection coverage: {report.finalSummary.detectionCoverage} · Detected: {report.finalSummary.techniquesDetected.join(', ') || 'None'} · Gaps: {report.finalSummary.detectionGaps.join(', ') || 'None'}</p>
          </div>
        </section>
      )}

      <section className="rounded-xl border border-white/[0.08] bg-[#131a2b] p-5">
        <div className="mb-4 flex items-center justify-between">
          <div><h2 className="text-lg font-semibold text-white">Simulation history</h2><p className="mt-1 text-sm text-slate-500">Synthetic runs only. Deletion does not remove genuine endpoint logs or detections.</p></div>
          <ShieldAlert size={17} className="text-slate-500" />
        </div>
        {history.length === 0 ? (
          <p className="rounded-lg border border-dashed border-white/10 p-8 text-center text-sm text-slate-500">No synthetic simulations have been run.</p>
        ) : (
          <div className="space-y-2">
            {history.map((session) => (
              <article key={session._id} className="rounded-lg border border-white/[0.06] p-4">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <button type="button" onClick={() => openReport(session)} className="text-left">
                    <strong className="text-sm text-white">{session.name}</strong>
                    <p className="mt-1 text-xs text-slate-500">{session.simulationId} · {formatDate(session.startedAt)}</p>
                  </button>
                  <div className="flex items-center gap-2">
                    <span className="text-xs text-slate-400">{session.detectionsGenerated}/{session.selectedTechniques.length} detections</span>
                    <SeverityBadge severity={session.status === 'failed' ? 'Medium' : 'Low'} />
                    <button type="button" aria-label={`Open report ${session.simulationId}`} onClick={() => openReport(session)} className="rounded border border-white/10 p-2 text-slate-400">{openReportId === session.simulationId ? <ChevronDown size={14} /> : <ChevronRight size={14} />}</button>
                    <button type="button" aria-label={`Delete simulation ${session.simulationId}`} onClick={() => void deleteHistory(session.simulationId)} className="rounded border border-rose-500/20 p-2 text-rose-300"><Trash2 size={14} /></button>
                  </div>
                </div>
              </article>
            ))}
          </div>
        )}
      </section>
    </div>
  );
}
