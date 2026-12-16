import React, { useState, useEffect, useCallback, useMemo } from 'react';
import { Brain, AlertTriangle, Clock, Info } from 'lucide-react';
import { api } from '../services/api';
import { connectAuthenticatedSocket } from '../services/socket';
import ModuleHeading from '../components/ModuleHeading';
import { useSearchParams } from 'react-router-dom';

export default function Threats() {
  const [threats, setThreats] = useState([]);
  const [analyzing, setAnalyzing] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [selectedThreat, setSelectedThreat] = useState(null);
  const [incidentDetails, setIncidentDetails] = useState(null);
  const [detailsLoading, setDetailsLoading] = useState(false);
  const [noteDraft, setNoteDraft] = useState('');
  const [investigatingIncident, setInvestigatingIncident] = useState(false);
  const [originFilter, setOriginFilter] = useState('ALL');
  const [searchParams, setSearchParams] = useSearchParams();
  const linkedIncident = searchParams.get('incident');

  const fetchDetections = useCallback(async () => {
    setError('');
    try {
      const data = await api.get('/detections');
      setThreats(Array.isArray(data) ? data : (Array.isArray(data.items) ? data.items : []));
    } catch (err) {
      setError(err.message || 'Threat detections could not be loaded.');
    } finally {
      setLoading(false);
    }
  }, []);

  const fetchIncidentDetails = useCallback(async (incidentId) => {
    if (!incidentId) return;
    setDetailsLoading(true);
    try {
      const details = await api.get(`/threats/incidents/${incidentId}`);
      setIncidentDetails(details);
    } catch (err) {
      setError(err.message || 'Incident details could not be loaded.');
    } finally {
      setDetailsLoading(false);
    }
  }, []);

  useEffect(() => {
    fetchDetections();
  }, [fetchDetections]);

  useEffect(() => {
    if (linkedIncident) {
      setSelectedThreat(linkedIncident);
      fetchIncidentDetails(linkedIncident);
    }
  }, [linkedIncident, fetchIncidentDetails]);

  useEffect(() => {
    const socket = connectAuthenticatedSocket();
    socket.on('threat:detected', () => fetchDetections());
    socket.on('threat:updated', () => fetchDetections());
    socket.on('analysis:completed', () => fetchDetections());
    return () => socket.disconnect();
  }, [fetchDetections]);

  const handleRunAnalysis = async () => {
    setAnalyzing(true);
    try {
      await api.post('/analyze');
      fetchDetections(); // Refresh list after analysis
    } catch (err) {
      setError(err.message || 'Failed to connect to the analysis engine.');
    } finally {
      setAnalyzing(false);
    }
  };

  const toggleIncident = (threatId) => {
    if (selectedThreat === threatId) {
      setSelectedThreat(null);
      setIncidentDetails(null);
      const next = new URLSearchParams(searchParams);
      next.delete('incident');
      setSearchParams(next, { replace: true });
      return;
    }
    setSelectedThreat(threatId);
    setNoteDraft('');
    setSearchParams({ incident: threatId }, { replace: true });
  };

  const changeIncidentStatus = async (threatId, status) => {
    try {
      await api.put(`/threats/${threatId}/status`, { status });
      await fetchDetections();
      await fetchIncidentDetails(threatId);
    } catch (updateError) {
      setError(updateError.message || 'Incident status could not be updated.');
    }
  };

  const addIncidentNote = async (threatId) => {
    if (!noteDraft.trim()) return;
    try {
      await api.post(`/threats/${threatId}/notes`, { note: noteDraft });
      setNoteDraft('');
      await fetchIncidentDetails(threatId);
    } catch (noteError) {
      setError(noteError.message || 'Incident note could not be saved.');
    }
  };

  const runIncidentInvestigation = async (threatId) => {
    setInvestigatingIncident(true);
    try {
      await api.post(`/analysis/threats/${threatId}/investigate`);
      await fetchIncidentDetails(threatId);
    } catch (investigationError) {
      setError(investigationError.message || 'Incident investigation could not be completed.');
    } finally {
      setInvestigatingIncident(false);
    }
  };

  const filteredThreats = useMemo(() => {
    if (originFilter === 'LIVE') return threats.filter((threat) => (threat.sourceKind || 'LIVE') === 'LIVE');
    if (originFilter === 'DEMO') return threats.filter((threat) => (threat.sourceKind || 'LIVE') === 'DEMO');
    return threats;
  }, [originFilter, threats]);

  return (
    <div className="workspace-page">
      <ModuleHeading
        eyebrow="DETECT / AI ANALYSIS"
        title="AI threat"
        emphasis="detection."
        description="Behavioral analysis powered by machine learning."
        action={(
          <button
            type="button"
            onClick={handleRunAnalysis}
            disabled={analyzing}
            className="module-primary-action"
          >
            <Brain className={analyzing ? 'animate-pulse' : ''} size={16} />
            {analyzing ? 'Analyzing…' : 'Run AI analysis'}
          </button>
        )}
      />

      {error && (
        <div className="data-error" role="alert">
          <AlertTriangle size={17} />
          <span>{error}</span>
          <button type="button" onClick={fetchDetections}>Retry</button>
        </div>
      )}
      <div className="mb-4 flex items-center gap-2" aria-label="Detection origin filter">
        {[
          ['ALL', 'All detections'],
          ['LIVE', 'Genuine endpoint'],
          ['DEMO', 'SIMULATED']
        ].map(([value, label]) => (
          <button
            type="button"
            key={value}
            onClick={() => setOriginFilter(value)}
            className={`rounded-lg border px-3 py-2 text-xs ${originFilter === value ? 'border-emerald-400/40 bg-emerald-500/10 text-emerald-300' : 'border-white/10 text-slate-400'}`}
          >
            {label}
          </button>
        ))}
      </div>
      {loading ? (
        <div className="flex items-center justify-center p-10">
          <div className="w-8 h-8 rounded-full border-t-2 border-[#00f0ff] animate-spin"></div>
        </div>
      ) : (
        <div className="flex flex-col gap-4">
          {filteredThreats.length === 0 ? (
            <div className="text-slate-500 py-6 text-center">
              {error ? 'Threat detections are unavailable.' : 'No detections match the selected origin filter.'}
            </div>
          ) : (
            filteredThreats.map((threat) => {
              const normalizedSeverity = String(threat.severity || 'Low').toLowerCase();
              const isCritical = normalizedSeverity === 'critical';
              const isHigh = normalizedSeverity === 'high';
              const threatId = threat._id || threat.id;
              const deviceName = threat.device?.hostName || 'Unknown device';
              const status = threat.status || 'New';
              const timestamp = threat.detectedAt || threat.timestamp;
              const normalizedStatus = status === 'Under Investigation' ? 'Investigating' : status;
              
              return (
                <div key={threatId} onClick={() => toggleIncident(threatId)} className={`flex items-start gap-4 p-5 rounded-xl border cursor-pointer ${
                  isCritical || isHigh
                    ? 'bg-[#1a0f14] border-rose-900/50'
                    : 'bg-[#14120b] border-amber-900/50'
                }`}>
                  
                  {/* Icon Container */}
                  <div className={`mt-1 flex items-center justify-center w-10 h-10 rounded-lg shrink-0 ${
                    isCritical ? 'bg-rose-500/10' : 'bg-transparent'
                  }`}>
                    {isCritical 
                      ? <AlertTriangle className="w-5 h-5 text-rose-500" />
                      : <Clock className="w-5 h-5 text-amber-500" />
                    }
                  </div>

                  {/* Content */}
                  <div className="flex-1 flex flex-col gap-3">
                    
                    {/* Meta Row */}
                    <div className="flex items-center gap-3 text-xs font-medium text-slate-400">
                      <div className={`px-2 py-0.5 rounded text-[10px] font-bold uppercase tracking-wider ${
                        isCritical || isHigh ? 'bg-rose-500/20 text-rose-500' : 'bg-amber-500/20 text-amber-500'
                      }`}>
                        {normalizedStatus}
                      </div>
                      <span>{timestamp ? new Date(timestamp).toLocaleString() : 'Time unavailable'}</span>
                      <span>·</span>
                      <span>Risk: {threat.riskScore ?? 0}/100</span>
                      <span>·</span>
                      <span>{deviceName}</span>
                      <span>·</span>
                      <span>{threat.sourceKind || 'LIVE'}</span>
                    </div>

                    {/* Title */}
                    <h3 className="text-base text-slate-200 font-medium">{threat.title}</h3>
                    <div className="text-xs text-slate-500 uppercase tracking-wider">
                      {threat.category || 'UNCLASSIFIED'} · Evidence quality: {threat.evidenceQuality || 'low'}
                    </div>

                    {/* Explanation Box */}
                    <div className={`flex items-start gap-2 p-3 rounded-lg text-sm ${
                      isCritical ? 'bg-rose-950/20 text-slate-400' : 'bg-[#1a1814] text-slate-400'
                    }`}>
                      <Info className="w-4 h-4 mt-0.5 shrink-0 opacity-50" />
                      <p>{threat.explanation || 'No supporting explanation is available.'}</p>
                    </div>
                    {selectedThreat === threatId && (
                      <div className="p-3 rounded-lg border border-slate-800 text-sm text-slate-400" onClick={(event) => event.stopPropagation()}>
                        <div className="flex flex-wrap items-center justify-between gap-3 mb-3">
                          <strong className="text-slate-300">Incident management</strong>
                          <div className="flex items-center gap-2">
                            <span>Incident status</span>
                            <select
                              value={normalizedStatus}
                              className="bg-[#0b1019] border border-slate-700 rounded px-2 py-1"
                              onChange={(event) => changeIncidentStatus(threatId, event.target.value)}
                            >
                              <option>New</option>
                              <option>Open</option>
                              <option>Investigating</option>
                              <option>Resolved</option>
                              <option>False Positive</option>
                            </select>
                          </div>
                        </div>
                        {normalizedStatus === 'Contained' && <p className="mb-3 text-amber-300">Contained status is read-only until verified response actions are implemented.</p>}
                        <div className="mb-2">
                          <strong className="text-slate-300">Detection evidence</strong>
                        </div>
                        {(threat.evidence || []).length === 0 ? (
                          <p>No structured evidence was stored.</p>
                        ) : (
                          <ul className="list-disc pl-5">
                            {(threat.evidence || []).map((item, index) => (
                              <li key={`${item.eventId || 'event'}-${index}`}>{item.description}</li>
                            ))}
                          </ul>
                        )}
                        {(threat.recommendations || []).length > 0 && (
                          <div className="mt-3">
                            <strong className="text-slate-300">Recommended investigation</strong>
                            <ul className="list-disc pl-5 mt-1">
                              {threat.recommendations.map((item, index) => <li key={index}>{item}</li>)}
                            </ul>
                          </div>
                        )}
                        <div className="mt-4">
                          <strong className="text-slate-300">Investigation notes</strong>
                          <div className="mt-2 flex flex-col gap-2">
                          <textarea
                            value={noteDraft}
                            onChange={(event) => setNoteDraft(event.target.value)}
                            maxLength={5000}
                            rows={3}
                            className="w-full bg-[#0b1019] border border-slate-700 rounded px-2 py-1"
                            placeholder="Add an audit-recorded note"
                          />
                          <button type="button" className="module-primary-action self-start" disabled={!noteDraft.trim()} onClick={() => addIncidentNote(threatId)}>Add note</button>
                          </div>
                        </div>
                        <div className="mt-4 flex items-center justify-between gap-3">
                          <strong className="text-slate-300">Evidence timeline and AI investigations</strong>
                          <button
                            type="button"
                            className="module-primary-action"
                            disabled={investigatingIncident}
                            onClick={() => runIncidentInvestigation(threatId)}
                          >
                            {investigatingIncident ? 'Investigating…' : 'Run AI investigation'}
                          </button>
                        </div>
                        {detailsLoading ? <p className="mt-3">Loading incident records…</p> : incidentDetails && (
                          <div className="mt-3 space-y-4">
                            <section>
                              <h4 className="text-slate-300 font-semibold">Related endpoint events</h4>
                              {incidentDetails.timeline?.length ? (
                                <ol className="mt-2 space-y-2">
                                  {incidentDetails.timeline.map((event) => (
                                    <li key={event.eventId} className="border-l border-slate-700 pl-3">
                                      <div>{event.occurredAt ? new Date(event.occurredAt).toLocaleString() : 'Time unavailable'} · {event.category}/{event.eventType}</div>
                                      <div className="text-xs text-slate-500 break-all">{JSON.stringify(event.payload || {})}</div>
                                    </li>
                                  ))}
                                </ol>
                              ) : <p className="mt-1">No linked endpoint events are available.</p>}
                            </section>
                            <section>
                              <h4 className="text-slate-300 font-semibold">AI investigation history</h4>
                              {incidentDetails.investigations?.length ? incidentDetails.investigations.map((item) => (
                                <article key={item._id} className="mt-2 rounded border border-slate-800 p-3">
                                  <div className="text-xs text-slate-500">{item.startedAt ? new Date(item.startedAt).toLocaleString() : 'Time unavailable'} · {item.providerStatus || item.status}</div>
                                  <p className="mt-1 text-slate-300">{item.report?.executiveSummary || item.summary}</p>
                                  {item.report?.whatHappened && <p className="mt-2">{item.report.whatHappened}</p>}
                                  {item.report?.recommendedInvestigationSteps?.length > 0 && (
                                    <ul className="mt-2 list-disc pl-5">
                                      {item.report.recommendedInvestigationSteps.map((step, index) => <li key={index}>{step}</li>)}
                                    </ul>
                                  )}
                                  <p className="mt-2 text-xs text-amber-300">Recommendations are advisory; no endpoint action was performed.</p>
                                </article>
                              )) : <p className="mt-1">No AI investigations have been recorded.</p>}
                            </section>
                            <section>
                              <h4 className="text-slate-300 font-semibold">Audit history</h4>
                              {incidentDetails.auditHistory?.length ? incidentDetails.auditHistory.map((entry) => (
                                <div key={entry._id} className="mt-2 text-xs">
                                  {new Date(entry.occurredAt).toLocaleString()} · {entry.action}
                                  {entry.action === 'status_changed' ? `: ${entry.previousStatus} → ${entry.newStatus}` : `: ${entry.note}`}
                                </div>
                              )) : <p className="mt-1">No status or note changes recorded.</p>}
                            </section>
                          </div>
                        )}
                      </div>
                    )}

                  </div>
                </div>
              );
            })
          )}
        </div>
      )}

    </div>
  );
}
