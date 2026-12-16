import { createElement, useCallback, useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  Brain,
  CalendarClock,
  CheckCircle2,
  ChevronRight,
  CircleHelp,
  Download,
  FileSearch,
  FileText,
  FlaskConical,
  LoaderCircle,
  MessageSquareText,
  Network,
  RefreshCw,
  ShieldAlert,
  Sparkles
} from 'lucide-react';
import ModuleHeading from '../components/ModuleHeading';
import { api } from '../services/api';
import { connectAuthenticatedSocket } from '../services/socket';

const TABS = [
  { id: 'investigate', label: 'Threat investigation', icon: FileSearch },
  { id: 'correlation', label: 'Event correlation', icon: Network },
  { id: 'assistant', label: 'Ask ZeroShield AI', icon: MessageSquareText },
  { id: 'behavior', label: 'Behavioral insights', icon: Network },
  { id: 'simulations', label: 'Simulation reports', icon: FlaskConical },
  { id: 'reports', label: 'Reports & history', icon: FileText }
];

function formatDate(value) {
  if (!value) return 'Unavailable';
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? 'Unavailable' : date.toLocaleString();
}

function Stat({ label, value, note, icon: Icon }) {
  return (
    <article className="ai-stat">
      <div className="ai-stat-label"><span>{label}</span>{createElement(Icon, { size: 16 })}</div>
      <strong>{value}</strong>
      <small>{note}</small>
    </article>
  );
}

function Panel({ title, description, children, action }) {
  return (
    <section className="ai-panel">
      <div className="ai-panel-heading">
        <div>
          <h2>{title}</h2>
          {description && <p>{description}</p>}
        </div>
        {action}
      </div>
      {children}
    </section>
  );
}

function downloadReport(report, filename = 'zeroshield-security-report.json') {
  const blob = new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  anchor.click();
  URL.revokeObjectURL(url);
}

function ThreatOption({ threat }) {
  return (
    <>
      {threat.title} · {threat.severity} · {threat.riskScore}/100 · {threat.device?.hostName || 'Unknown device'} · {threat.sourceKind || 'LIVE'}
    </>
  );
}

export default function AIAnalysis() {
  const [overview, setOverview] = useState({
    totalAnalyses: 0,
    devicesAnalysed: 0,
    threatsInvestigated: 0,
    highRiskFindings: 0,
    history: []
  });
  const [threats, setThreats] = useState([]);
  const [devices, setDevices] = useState([]);
  const [history, setHistory] = useState([]);
  const [activeTab, setActiveTab] = useState('investigate');
  const [selectedThreatId, setSelectedThreatId] = useState('');
  const [selectedDeviceId, setSelectedDeviceId] = useState('');
  const [investigation, setInvestigation] = useState(null);
  const [correlation, setCorrelation] = useState(null);
  const [behavior, setBehavior] = useState(null);
  const [assistantQuestion, setAssistantQuestion] = useState('');
  const [assistantResult, setAssistantResult] = useState(null);
  const [openedReport, setOpenedReport] = useState(null);
  const [report, setReport] = useState(null);
  const [simulationHistory, setSimulationHistory] = useState([]);
  const [simulationAnalysis, setSimulationAnalysis] = useState(null);
  const [historyFilters, setHistoryFilters] = useState({
    from: '',
    to: '',
    deviceId: '',
    category: '',
    riskLevel: '',
    status: ''
  });
  const [loading, setLoading] = useState(true);
  const [working, setWorking] = useState(false);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');

  const selectedThreat = useMemo(
    () => threats.find((threat) => threat._id === selectedThreatId) || null,
    [threats, selectedThreatId]
  );

  const loadPageData = useCallback(async () => {
    setError('');
    try {
      const [nextOverview, threatResponse, deviceResponse, simulationResponse] = await Promise.all([
        api.get('/analysis/overview'),
        api.get('/analysis/threats?limit=200'),
        api.get('/devices'),
        api.get('/simulations/history?limit=50')
      ]);
      setOverview(nextOverview);
      setThreats(Array.isArray(threatResponse.items) ? threatResponse.items : []);
      setDevices(Array.isArray(deviceResponse) ? deviceResponse : []);
      setSimulationHistory(Array.isArray(simulationResponse.items) ? simulationResponse.items : []);
    } catch (requestError) {
      setError(requestError.message || 'AI analysis data could not be loaded.');
    } finally {
      setLoading(false);
    }
  }, []);

  const loadHistory = useCallback(async () => {
    const query = new URLSearchParams();
    Object.entries(historyFilters).forEach(([key, value]) => {
      if (value) query.set(key, value);
    });
    try {
      const result = await api.get(`/analysis/history?${query.toString()}`);
      setHistory(Array.isArray(result.items) ? result.items : []);
    } catch (requestError) {
      setError(requestError.message || 'Analysis history could not be loaded.');
    }
  }, [historyFilters]);

  useEffect(() => {
    loadPageData();
  }, [loadPageData]);

  useEffect(() => {
    loadHistory();
  }, [loadHistory]);

  useEffect(() => {
    const socket = connectAuthenticatedSocket();
    const refresh = () => {
      loadPageData();
      loadHistory();
    };
    socket.on('analysis:completed', refresh);
    socket.on('threat:detected', refresh);
    socket.on('threat:updated', refresh);
    socket.on('simulation:completed', refresh);
    return () => socket.disconnect();
  }, [loadHistory, loadPageData]);

  const handleInvestigate = async (event) => {
    event.preventDefault();
    if (!selectedThreatId) {
      setError('Select an existing detected threat before starting an investigation.');
      return;
    }
    setWorking(true);
    setError('');
    setNotice('');
    try {
      const result = await api.post(`/analysis/threats/${selectedThreatId}/investigate`, {});
      setInvestigation(result);
      setNotice('Investigation completed from stored threat and endpoint event evidence.');
      await Promise.all([loadPageData(), loadHistory()]);
    } catch (requestError) {
      setError(requestError.message || 'Threat investigation could not be completed.');
    } finally {
      setWorking(false);
    }
  };

  const handleAsk = async (event) => {
    event.preventDefault();
    setWorking(true);
    setError('');
    setAssistantResult(null);
    try {
      const result = await api.post('/analysis/ask', {
        question: assistantQuestion,
        ...(selectedDeviceId ? { deviceId: selectedDeviceId } : {}),
        ...(selectedThreatId ? { threatId: selectedThreatId } : {})
      });
      setAssistantResult(result);
      await loadHistory();
    } catch (requestError) {
      setError(requestError.message || 'ZeroShield AI could not answer this question.');
    } finally {
      setWorking(false);
    }
  };

  const handleCorrelate = async (event) => {
    event.preventDefault();
    if (!selectedDeviceId) {
      setError('Select a device before correlating its events.');
      return;
    }
    setWorking(true);
    setError('');
    try {
      const result = await api.post('/analysis/correlate', { deviceId: selectedDeviceId });
      setCorrelation(result);
      await loadHistory();
    } catch (requestError) {
      setError(requestError.message || 'Security events could not be correlated.');
    } finally {
      setWorking(false);
    }
  };

  const handleBehavior = async (event) => {
    event.preventDefault();
    if (!selectedDeviceId) {
      setError('Select a device to review its behavioral history.');
      return;
    }
    setWorking(true);
    setError('');
    try {
      const result = await api.get(`/analysis/behavior?deviceId=${encodeURIComponent(selectedDeviceId)}&days=30`);
      setBehavior(result);
      await loadHistory();
    } catch (requestError) {
      setError(requestError.message || 'Behavioral insights could not be loaded.');
    } finally {
      setWorking(false);
    }
  };

  const handleAnalyzeSimulation = async (simulationId) => {
    setWorking(true);
    setError('');
    setNotice('');
    try {
      const result = await api.post(`/analysis/simulations/${simulationId}/analyze`, {});
      setSimulationAnalysis(result);
      setNotice('SIMULATED ACTIVITY: analysis saved from the stored simulation report.');
      await Promise.all([loadPageData(), loadHistory()]);
    } catch (requestError) {
      setError(requestError.message || 'The simulation report could not be analyzed.');
    } finally {
      setWorking(false);
    }
  };

  const handleGenerateReport = async () => {
    setWorking(true);
    setError('');
    setNotice('');
    try {
      const result = await api.post('/analysis/reports', {
        ...(selectedDeviceId ? { deviceIds: [selectedDeviceId] } : {})
      });
      setReport({ id: result.reportId, ...result.report });
      setNotice('Security report generated and saved to analysis history.');
      await Promise.all([loadPageData(), loadHistory()]);
    } catch (requestError) {
      setError(requestError.message || 'Security report could not be generated.');
    } finally {
      setWorking(false);
    }
  };

  const openHistoryItem = async (item) => {
    setWorking(true);
    setError('');
    try {
      const result = await api.get(`/analysis/history/${item._id}`);
      setOpenedReport(result);
      setActiveTab('reports');
    } catch (requestError) {
      setError(requestError.message || 'The saved analysis could not be reopened.');
    } finally {
      setWorking(false);
    }
  };

  const clearMessage = () => {
    setError('');
    setNotice('');
  };

  const maxTrend = Math.max(1, ...(behavior?.trends || []).map((item) => item.total));

  return (
    <main className="workspace-page ai-analysis-page">
      <ModuleHeading
        eyebrow="INVESTIGATE / AI ANALYSIS"
        title="AI security"
        emphasis="analysis."
        description="Investigate existing detections, correlate authorized endpoint evidence, and generate auditable reports."
        action={(
          <button type="button" className="module-primary-action" onClick={handleGenerateReport} disabled={working}>
            {working ? <LoaderCircle size={16} className="ai-spin" /> : <FileText size={16} />}
            Generate report
          </button>
        )}
      />

      {error && (
        <div className="data-error" role="alert">
          <AlertTriangle size={17} /><span>{error}</span>
          <button type="button" onClick={clearMessage}>Dismiss</button>
        </div>
      )}
      {notice && <div className="ai-notice"><CheckCircle2 size={16} />{notice}</div>}

      <section className="ai-stats" aria-label="AI analysis overview">
        <Stat label="Total analyses" value={loading ? '—' : overview.totalAnalyses} note="Saved investigation records" icon={Brain} />
        <Stat label="Devices analysed" value={loading ? '—' : overview.devicesAnalysed} note="Distinct authorized endpoints" icon={Network} />
        <Stat label="Threats investigated" value={loading ? '—' : overview.threatsInvestigated} note="Existing threat records reviewed" icon={FileSearch} />
        <Stat label="High-risk findings" value={loading ? '—' : overview.highRiskFindings} note="High/critical threat records; prioritization only" icon={ShieldAlert} />
      </section>

      <nav className="ai-tabs" aria-label="AI analysis tools">
        {TABS.map(({ id, label, icon }) => (
          <button
            type="button"
            key={id}
            className={activeTab === id ? 'ai-tab ai-tab-active' : 'ai-tab'}
            onClick={() => { setActiveTab(id); clearMessage(); }}
          >
            {createElement(icon, { size: 15 })}{label}
          </button>
        ))}
      </nav>

      {activeTab === 'investigate' && (
        <div className="ai-content-grid">
          <Panel
            title="Investigate a detected threat"
            description="Analysis uses an existing threat record and the event evidence already stored for its device."
          >
            <form className="ai-form" onSubmit={handleInvestigate}>
              <label>
                <span>Existing detection</span>
                <select value={selectedThreatId} onChange={(event) => setSelectedThreatId(event.target.value)}>
                  <option value="">Select a threat record</option>
                  {threats.map((threat) => (
                    <option key={threat._id} value={threat._id}>{ThreatOption({ threat })}</option>
                  ))}
                </select>
              </label>
              {selectedThreat && (
                <div className="ai-selected-threat">
                  <span className={`ai-severity ai-severity-${String(selectedThreat.severity).toLowerCase()}`}>
                    {selectedThreat.severity}
                  </span>
                  <span>{selectedThreat.category} · Risk {selectedThreat.riskScore}/100 · {selectedThreat.sourceKind || 'LIVE'}</span>
                </div>
              )}
              <button type="submit" className="module-primary-action" disabled={working || !selectedThreatId}>
                {working ? <LoaderCircle size={15} className="ai-spin" /> : <Sparkles size={15} />}
                Investigate selected threat
              </button>
            </form>
            {!loading && threats.length === 0 && (
              <div className="ai-empty"><CircleHelp size={18} />No detected threats are available to investigate yet. Analysis does not create detections.</div>
            )}
          </Panel>

          {investigation && (
            <>
              <Panel
                title="Investigation findings"
                description={`${investigation.device?.hostName || 'Device unavailable'} · ${investigation.threat?.sourceKind || 'LIVE'} evidence`}
                action={<button className="ai-icon-button" type="button" onClick={() => downloadReport(investigation, `investigation-${investigation.threat.id}.json`)} aria-label="Export investigation"><Download size={15} /></button>}
              >
                <div className="ai-report-summary">
                  <strong>{investigation.threat?.title}</strong>
                  <p>{investigation.summary}</p>
                  <p><b>Potential impact:</b> {investigation.potentialImpact}</p>
                </div>
                <div className="ai-risk-box">
                  <span>Risk assessment</span>
                  <strong>{investigation.riskAssessment.level} · {investigation.riskAssessment.score}/100</strong>
                  <p>{investigation.riskAssessment.methodology}</p>
                  <ul>{investigation.riskAssessment.factors.map((factor) => <li key={factor.factor}>{factor.factor}: {factor.points > 0 ? '+' : ''}{factor.points} — {factor.basis}</li>)}</ul>
                </div>
              </Panel>
              <Panel title="Related event timeline" description="Confirmed links require direct event/process/hash evidence. Time proximity alone is labeled possible.">
                {investigation.relatedEvents?.length ? (
                  <ol className="ai-timeline">
                    {investigation.relatedEvents.map((item) => (
                      <li key={item.eventId}>
                        <time>{formatDate(item.occurredAt)}</time>
                        <div>
                          <strong>{item.category} / {item.eventType} <span className={`ai-relation ai-relation-${item.relationship}`}>{item.relationship}</span></strong>
                          <p>{item.relationshipReason}</p>
                          <small>{item.sourceKind} · event {item.eventId}</small>
                          <pre>{JSON.stringify(item.payload, null, 2)}</pre>
                        </div>
                      </li>
                    ))}
                  </ol>
                ) : <div className="ai-empty">No related security events were available in the investigation window.</div>}
              </Panel>
              <Panel title="Investigation recommendations">
                <ul className="ai-recommendations">
                  {(investigation.recommendations || []).map((item, index) => <li key={index}>{item}</li>)}
                </ul>
              </Panel>
            </>
          )}
        </div>
      )}

      {activeTab === 'assistant' && (
        <div className="ai-content-grid">
          <Panel title="Ask ZeroShield AI" description="Answers are grounded in the security events and threat records you are authorized to access.">
            <form className="ai-form" onSubmit={handleAsk}>
              <label>
                <span>Limit to device (optional)</span>
                <select value={selectedDeviceId} onChange={(event) => setSelectedDeviceId(event.target.value)}>
                  <option value="">All devices I can access</option>
                  {devices.map((device) => <option key={device._id} value={device._id}>{device.hostName} · {device.osName}</option>)}
                </select>
              </label>
              <label>
                <span>Threat context (optional)</span>
                <select value={selectedThreatId} onChange={(event) => setSelectedThreatId(event.target.value)}>
                  <option value="">Search relevant records</option>
                  {threats.map((threat) => <option key={threat._id} value={threat._id}>{threat.title} · {threat.severity}</option>)}
                </select>
              </label>
              <label>
                <span>Your cybersecurity question</span>
                <textarea
                  value={assistantQuestion}
                  onChange={(event) => setAssistantQuestion(event.target.value)}
                  minLength={3}
                  maxLength={2000}
                  rows={4}
                  required
                  placeholder="What unusual activities occurred recently?"
                />
              </label>
              <div className="ai-prompt-chips">
                {[
                  'Why is this device considered risky?',
                  'What should I investigate first?',
                  'Summarize recent security activity.'
                ].map((prompt) => (
                  <button type="button" key={prompt} onClick={() => setAssistantQuestion(prompt)}>{prompt}</button>
                ))}
              </div>
              <button type="submit" className="module-primary-action" disabled={working || assistantQuestion.trim().length < 3}>
                {working ? <LoaderCircle size={15} className="ai-spin" /> : <MessageSquareText size={15} />}
                Ask using stored evidence
              </button>
            </form>
          </Panel>
          {assistantResult && (
            <Panel title="Evidence-based answer" description={`${assistantResult.evidence.threatCount} threat record(s) · ${assistantResult.evidence.eventCount} event(s) referenced`}>
              <div className="ai-answer"><p>{assistantResult.answer}</p></div>
              <div className="ai-source-list">
                <strong>Evidence references</strong>
                {assistantResult.evidence.threatIds.map((id) => <small key={id}>Threat record: {id}</small>)}
                {assistantResult.evidence.eventIds.map((id) => <small key={id}>Security event: {id}</small>)}
                {!assistantResult.evidence.threatIds.length && !assistantResult.evidence.eventIds.length && <small>No source records were found for this answer.</small>}
                <small>Sources: {assistantResult.evidence.sourceKinds.join(', ') || 'none'}</small>
              </div>
            </Panel>
          )}
        </div>
      )}

      {activeTab === 'correlation' && (
        <div className="ai-content-grid">
          <Panel title="Correlate endpoint events" description="Compare process identity, file hashes, explicit event references, device identity, and time. A time-only match is marked as possible, not confirmed.">
            <form className="ai-form ai-inline-form" onSubmit={handleCorrelate}>
              <label>
                <span>Authorized device</span>
                <select value={selectedDeviceId} onChange={(event) => setSelectedDeviceId(event.target.value)} required>
                  <option value="">Select a device</option>
                  {devices.map((device) => <option key={device._id} value={device._id}>{device.hostName} · {device.osName}</option>)}
                </select>
              </label>
              <button type="submit" className="module-primary-action" disabled={working || !selectedDeviceId}>
                {working ? <LoaderCircle size={15} className="ai-spin" /> : <Network size={15} />}
                Correlate stored events
              </button>
            </form>
          </Panel>
          {correlation && (
            <Panel title="Correlated chronological timeline" description={`${correlation.eventCount} event(s). ${correlation.relationshipDefinitions.confirmed}`}>
              {correlation.timeline.length ? (
                <ol className="ai-timeline">
                  {correlation.timeline.map((item) => (
                    <li key={item.eventId}>
                      <time>{formatDate(item.occurredAt)}</time>
                      <div>
                        <strong>{item.category} / {item.eventType} <span className={`ai-relation ai-relation-${item.relationship}`}>{item.relationship}</span></strong>
                        <p>{item.relationshipReason}</p>
                        <small>{item.sourceKind} · event {item.eventId}</small>
                      </div>
                    </li>
                  ))}
                </ol>
              ) : <div className="ai-empty">No security events are stored for this device.</div>}
            </Panel>
          )}
        </div>
      )}

      {activeTab === 'behavior' && (
        <div className="ai-content-grid">
          <Panel title="Behavioral insights" description="Historical activity is summarized from stored endpoint events and a trained per-device Isolation Forest when available.">
            <form className="ai-form ai-inline-form" onSubmit={handleBehavior}>
              <label>
                <span>Device</span>
                <select value={selectedDeviceId} onChange={(event) => setSelectedDeviceId(event.target.value)} required>
                  <option value="">Select an authorized device</option>
                  {devices.map((device) => <option key={device._id} value={device._id}>{device.hostName} · {device.osName}</option>)}
                </select>
              </label>
              <button type="submit" className="module-primary-action" disabled={working || !selectedDeviceId}>
                {working ? <LoaderCircle size={15} className="ai-spin" /> : <RefreshCw size={15} />}
                Analyze 30 days
              </button>
            </form>
          </Panel>
          {behavior && (
            <>
              <Panel title="Baseline status" description={behavior.device.hostName}>
                <div className="ai-baseline-status">
                  <span className={`ai-status-dot ai-status-${behavior.baseline.status}`} />
                  <strong>{behavior.baseline.status.replace('_', ' ')}</strong>
                  <p>{behavior.baseline.note}</p>
                  <small>{behavior.eventCount} stored events · {behavior.anomalyCount} identified anomaly result(s) · not a probability</small>
                </div>
              </Panel>
              <Panel title="Activity trends" description="Daily event counts by category; an empty day means no stored events, not confirmed normality.">
                {behavior.trends.length ? (
                  <div className="ai-trend-list">
                    {behavior.trends.map((day) => (
                      <div className="ai-trend-row" key={day.date}>
                        <time>{day.date}</time>
                        <div className="ai-trend-track"><span style={{ width: `${Math.max(3, (day.total / maxTrend) * 100)}%` }} /></div>
                        <strong>{day.total}</strong>
                        <small>P {day.process} · N {day.network} · L {day.login} · F {day.file} · A {day.anomalies}</small>
                      </div>
                    ))}
                  </div>
                ) : <div className="ai-empty">No endpoint events were stored for this device during the selected period.</div>}
              </Panel>
              <Panel title="Anomalous activity">
                {behavior.anomalies.length ? (
                  <div className="ai-event-list">
                    {behavior.anomalies.map((item) => (
                      <article key={item.eventId}>
                        <strong>{item.category || 'Endpoint activity'} · {item.eventId}</strong>
                        <span>{formatDate(item.occurredAt)} · {item.sourceKind || 'LIVE'} · {item.source} anomaly flag</span>
                        {item.featureInformation && <small>{JSON.stringify(item.featureInformation)}</small>}
                      </article>
                    ))}
                  </div>
                ) : <div className="ai-empty">No events were flagged as anomalous by the available baseline. This does not establish that all activity was normal.</div>}
              </Panel>
            </>
          )}
        </div>
      )}

      {activeTab === 'simulations' && (
        <div className="ai-content-grid">
          <Panel
            title="Synthetic simulation reports"
            description="Analyze stored database-only simulation reports. These runs are never combined with genuine endpoint telemetry."
          >
            {loading ? (
              <div className="ai-empty"><LoaderCircle size={18} className="ai-spin" />Loading simulation history…</div>
            ) : simulationHistory.length ? (
              <div className="ai-history-list">
                {simulationHistory.map((session) => (
                  <button
                    key={session._id}
                    type="button"
                    onClick={() => handleAnalyzeSimulation(session.simulationId)}
                    disabled={working || !session.report}
                  >
                    <span className="ai-history-icon"><FlaskConical size={15} /></span>
                    <span className="ai-history-copy">
                      <strong>{session.name} · {session.status}</strong>
                      <small>{session.simulationId} · {formatDate(session.startedAt)}</small>
                      <small>{session.detectionsGenerated}/{session.selectedTechniques?.length || 0} synthetic detections · {session.device?.hostName || 'Device unavailable'}</small>
                    </span>
                    <ChevronRight size={16} />
                  </button>
                ))}
              </div>
            ) : (
              <div className="ai-empty"><CircleHelp size={18} />No synthetic simulations are available yet.</div>
            )}
          </Panel>

          {simulationAnalysis && (
            <Panel
              title="Simulation AI analysis"
              description={`${simulationAnalysis.simulationId} · SIMULATED ACTIVITY ONLY`}
              action={<button className="ai-icon-button" type="button" onClick={() => downloadReport(simulationAnalysis, `simulation-analysis-${simulationAnalysis.simulationId}.json`)} aria-label="Export simulation analysis"><Download size={15} /></button>}
            >
              <div className="ai-report-summary">
                <p>{simulationAnalysis.summary}</p>
              </div>
              {simulationAnalysis.report?.simulationReport && (
                <div className="ai-report-sections">
                  <article>
                    <h3>Coverage</h3>
                    <p>{simulationAnalysis.report.detectedCount} of {simulationAnalysis.report.totalCount} techniques detected</p>
                  </article>
                  <article>
                    <h3>Detection gaps</h3>
                    <p>{simulationAnalysis.report.detectionGaps?.join(', ') || 'None'}</p>
                  </article>
                  <article>
                    <h3>Stored simulation report</h3>
                    <pre className="ai-json-report">{JSON.stringify(simulationAnalysis.report.simulationReport, null, 2)}</pre>
                  </article>
                </div>
              )}
            </Panel>
          )}
        </div>
      )}

      {activeTab === 'reports' && (
        <div className="ai-content-grid">
          {report && (
            <Panel title="Generated security report" description={`Saved report ${report.id}`} action={<button className="ai-icon-button" type="button" onClick={() => downloadReport(report)} aria-label="Export generated report"><Download size={15} /></button>}>
              <div className="ai-report-summary"><p>{report.executiveSummary}</p></div>
              <div className="ai-report-sections">
                <article><h3>Devices analyzed</h3><p>{report.devicesAnalyzed.map((device) => device.hostName).join(', ') || 'No device records available.'}</p></article>
                <article>
                  <h3>Threats investigated / important findings</h3>
                  {report.threatsInvestigated.length ? <ul>{report.threatsInvestigated.map((finding, index) => <li key={`${finding.title}-${index}`}>{finding.title} · {finding.category} · {finding.severity} · risk {finding.riskScore}/100 · {finding.sourceKind}</li>)}</ul> : <p>No detected threats were present in this report scope.</p>}
                </article>
                <article>
                  <h3>Supporting evidence</h3>
                  {report.supportingEvidence.length ? <ul>{report.supportingEvidence.slice(0, 40).map((item, index) => <li key={`${item.eventId || 'evidence'}-${index}`}>{item.eventId || 'Threat evidence'} · {item.category || 'rule evidence'} · {item.description || JSON.stringify(item.observedFields || {})} · {item.sourceKind || ''}</li>)}</ul> : <p>No supporting event evidence was stored.</p>}
                </article>
                <article><h3>Risk assessment</h3><p>{report.riskAssessment.score === null ? 'Unavailable · not assessed' : `${report.riskAssessment.level} · ${report.riskAssessment.score}/100`}</p><small>{report.riskAssessment.methodology}</small></article>
                <article><h3>Historical trends</h3><p>{report.historicalTrends.eventCount} events · {report.historicalTrends.anomalyCount} stored anomaly signals</p><small>Categories: {report.historicalTrends.categories.join(', ') || 'none'} · Sources: {report.historicalTrends.sourceKinds.join(', ') || 'none'}</small></article>
                <article><h3>Recommended investigation steps</h3><ul>{report.recommendedInvestigationSteps.map((step, index) => <li key={index}>{step}</li>)}</ul></article>
              </div>
            </Panel>
          )}
          {openedReport && (
            <Panel title="Reopened analysis record" description={`${openedReport.analysisType} · ${formatDate(openedReport.startedAt)}`} action={<button className="ai-icon-button" type="button" onClick={() => downloadReport(openedReport.report || openedReport)} aria-label="Export reopened report"><Download size={15} /></button>}>
              <p className="ai-history-summary">{openedReport.summary}</p>
              {openedReport.report && <pre className="ai-json-report">{JSON.stringify(openedReport.report, null, 2)}</pre>}
              {openedReport.answer && <div className="ai-answer">{openedReport.answer}</div>}
            </Panel>
          )}
          <Panel title="Analysis history" description="Saved analysis runs, investigations, assistant answers, and security reports.">
            <div className="ai-history-filters">
              <label><span>From</span><input type="date" value={historyFilters.from} onChange={(event) => setHistoryFilters({ ...historyFilters, from: event.target.value })} /></label>
              <label><span>To</span><input type="date" value={historyFilters.to} onChange={(event) => setHistoryFilters({ ...historyFilters, to: event.target.value })} /></label>
              <label><span>Device</span><select value={historyFilters.deviceId} onChange={(event) => setHistoryFilters({ ...historyFilters, deviceId: event.target.value })}><option value="">All devices</option>{devices.map((device) => <option value={device._id} key={device._id}>{device.hostName}</option>)}</select></label>
              <label><span>Category</span><select value={historyFilters.category} onChange={(event) => setHistoryFilters({ ...historyFilters, category: event.target.value })}><option value="">All categories</option>{['PROCESS', 'NETWORK', 'LOGIN', 'FILE', 'MALWARE', 'BEHAVIOR'].map((value) => <option key={value}>{value}</option>)}</select></label>
              <label><span>Risk</span><select value={historyFilters.riskLevel} onChange={(event) => setHistoryFilters({ ...historyFilters, riskLevel: event.target.value })}><option value="">All risk levels</option>{['Unavailable', 'Low', 'Medium', 'High', 'Critical'].map((value) => <option key={value}>{value}</option>)}</select></label>
              <label><span>Status</span><select value={historyFilters.status} onChange={(event) => setHistoryFilters({ ...historyFilters, status: event.target.value })}><option value="">All statuses</option>{['completed', 'failed', 'not_ready'].map((value) => <option key={value}>{value}</option>)}</select></label>
            </div>
            {history.length ? (
              <div className="ai-history-list">
                {history.map((item) => (
                  <button key={item._id} type="button" onClick={() => openHistoryItem(item)}>
                    <span className="ai-history-icon"><CalendarClock size={15} /></span>
                    <span className="ai-history-copy">
                      <strong>{item.analysisType?.replaceAll('-', ' ') || 'analysis'}{item.category ? ` · ${item.category}` : ''}</strong>
                      <small>{item.summary}</small>
                      <small>{formatDate(item.startedAt)} · {item.status}{item.riskLevel ? ` · ${item.riskLevel} risk` : ''}</small>
                    </span>
                    <ChevronRight size={16} />
                  </button>
                ))}
              </div>
            ) : <div className="ai-empty"><CalendarClock size={18} />No analysis records match the selected filters.</div>}
          </Panel>
        </div>
      )}

      <Panel
        title="Recent analysis history"
        description="Latest completed work from your authorized workspace."
        action={<button type="button" className="ai-text-button" onClick={() => setActiveTab('reports')}>View all <ChevronRight size={14} /></button>}
      >
        {overview.history.length ? (
          <div className="ai-recent-grid">
            {overview.history.slice(0, 4).map((item) => (
              <button type="button" key={item._id} onClick={() => openHistoryItem(item)}>
                <span>{item.analysisType?.replaceAll('-', ' ') || 'analysis'}</span>
                <strong>{item.summary}</strong>
                <small>{formatDate(item.startedAt)}</small>
              </button>
            ))}
          </div>
        ) : <div className="ai-empty">No analysis history is stored yet. Investigate an existing threat or generate a report to begin.</div>}
      </Panel>
    </main>
  );
}
