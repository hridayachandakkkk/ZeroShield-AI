import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { AlertTriangle, ChevronLeft, ChevronRight, Download, Search, Wifi, WifiOff, X } from 'lucide-react';
import { api } from '../services/api';
import ModuleHeading from '../components/ModuleHeading';
import { connectAuthenticatedSocket } from '../services/socket';

const PAGE_SIZE = 50;
const CATEGORY_FILTERS = [
  { label: 'All', value: '' },
  { label: 'API', value: 'api' },
  { label: 'Auth', value: 'auth' },
  { label: 'System', value: 'system' },
  { label: 'Threat', value: 'threat' },
  { label: 'Endpoint', value: 'endpoint' },
  { label: 'AI Analysis', value: 'ai_analysis' },
  { label: 'Response', value: 'response' },
];
const SEVERITIES = ['critical', 'high', 'medium', 'low', 'informational'];

function buildFilterQuery({ category, severity, search, fromDate, toDate }) {
  const query = new URLSearchParams();
  if (category) query.set('category', category);
  if (severity) query.set('severity', severity);
  if (search.trim()) query.set('search', search.trim());
  if (fromDate) query.set('from', new Date(`${fromDate}T00:00:00.000Z`).toISOString());
  if (toDate) query.set('to', new Date(`${toDate}T23:59:59.999Z`).toISOString());
  return query;
}

function categoryLabel(category) {
  return CATEGORY_FILTERS.find((filter) => filter.value === category)?.label || category || 'Unknown';
}

function severityClass(severity) {
  switch (severity) {
    case 'critical': return 'bg-rose-500/15 text-rose-400 border-rose-500/30';
    case 'high': return 'bg-orange-500/15 text-orange-300 border-orange-500/30';
    case 'medium': return 'bg-amber-500/15 text-amber-300 border-amber-500/30';
    case 'low': return 'bg-sky-500/10 text-sky-300 border-sky-500/25';
    default: return 'bg-white/5 text-slate-300 border-white/10';
  }
}

function formatTime(value) {
  if (!value) return '—';
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? '—' : date.toLocaleTimeString('en-US', { hour12: false });
}

function csvCell(value) {
  const text = value === null || value === undefined ? '' : String(value);
  return `"${text.replace(/"/g, '""')}"`;
}

function exportCsv(items) {
  const columns = [
    ['Event ID', (item) => item.eventId],
    ['Timestamp (UTC)', (item) => item.occurredAt],
    ['Category', (item) => categoryLabel(item.category)],
    ['Severity', (item) => item.severity],
    ['Source', (item) => item.source],
    ['Source device', (item) => item.device?.hostName || item.device?._id || ''],
    ['Source IP', (item) => item.sourceIP],
    ['Description', (item) => item.description],
    ['Detection method', (item) => item.detectionMethod],
    ['Confidence score', (item) => item.confidenceScore],
    ['Response status', (item) => item.responseStatus],
    ['Related incident ID', (item) => item.relatedIncidentId],
    ['Source kind', (item) => item.sourceKind],
  ];
  return [
    columns.map(([title]) => csvCell(title)).join(','),
    ...items.map((item) => columns.map(([, value]) => csvCell(value(item))).join(',')),
  ].join('\r\n');
}

export default function Logs() {
  const [category, setCategory] = useState('');
  const [severity, setSeverity] = useState('');
  const [search, setSearch] = useState('');
  const [fromDate, setFromDate] = useState('');
  const [toDate, setToDate] = useState('');
  const [page, setPage] = useState(1);
  const [logs, setLogs] = useState([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(true);
  const [exporting, setExporting] = useState(false);
  const [error, setError] = useState('');
  const [exportError, setExportError] = useState('');
  const [connection, setConnection] = useState('connecting');
  const [selectedLog, setSelectedLog] = useState(null);
  const refreshRef = useRef(() => {});
  const pageRef = useRef(page);

  const fetchLogs = useCallback(async (silent = false) => {
    if (!silent) setLoading(true);
    setError('');
    const query = buildFilterQuery({ category, severity, search, fromDate, toDate });
    query.set('page', String(page));
    query.set('limit', String(PAGE_SIZE));
    try {
      const result = await api.get(`/logs?${query.toString()}`);
      setLogs(Array.isArray(result.items) ? result.items : []);
      setTotal(Number(result.total) || 0);
    } catch (requestError) {
      setError(requestError.message || 'Security logs could not be loaded.');
    } finally {
      if (!silent) setLoading(false);
    }
  }, [category, fromDate, page, search, severity, toDate]);

  useEffect(() => {
    refreshRef.current = () => fetchLogs(true);
  }, [fetchLogs]);

  useEffect(() => {
    pageRef.current = page;
  }, [page]);

  useEffect(() => {
    fetchLogs();
  }, [fetchLogs]);

  useEffect(() => {
    const socket = connectAuthenticatedSocket();
    const refresh = () => {
      if (pageRef.current > 1) {
        setPage(1);
        return;
      }
      refreshRef.current();
    };
    const setConnected = () => {
      setConnection('connected');
      refresh();
    };
    const setDisconnected = () => setConnection('disconnected');
    socket.on('connect', setConnected);
    socket.on('disconnect', setDisconnected);
    socket.on('connect_error', setDisconnected);
    socket.on('security-log:new', refresh);
    if (socket.connected) setConnected();
    return () => {
      socket.off('connect', setConnected);
      socket.off('disconnect', setDisconnected);
      socket.off('connect_error', setDisconnected);
      socket.off('security-log:new', refresh);
      socket.disconnect();
    };
  }, []);

  const totalPages = Math.max(1, Math.ceil(total / PAGE_SIZE));
  const activeFilters = useMemo(
    () => Boolean(category || severity || search.trim() || fromDate || toDate),
    [category, fromDate, search, severity, toDate]
  );

  const updateFilter = (setter, value) => {
    setter(value);
    setPage(1);
  };

  const clearFilters = () => {
    setCategory('');
    setSeverity('');
    setSearch('');
    setFromDate('');
    setToDate('');
    setPage(1);
  };

  const handleExport = async () => {
    setExporting(true);
    setExportError('');
    const query = buildFilterQuery({ category, severity, search, fromDate, toDate });
    query.set('limit', '10000');
    try {
      const result = await api.get(`/logs/export?${query.toString()}`);
      const items = Array.isArray(result.items) ? result.items : [];
      if (items.length === 0) {
        setExportError('There are no matching logs to export.');
        return;
      }
      const blob = new Blob([exportCsv(items)], { type: 'text/csv;charset=utf-8' });
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement('a');
      anchor.href = url;
      anchor.download = `zeroshield-security-logs-${new Date().toISOString().slice(0, 10)}.csv`;
      document.body.appendChild(anchor);
      anchor.click();
      anchor.remove();
      URL.revokeObjectURL(url);
      if (result.truncated) {
        setExportError(`Export contains the first ${items.length} of ${result.total} matching records.`);
      }
    } catch (requestError) {
      setExportError(requestError.message || 'The filtered logs could not be exported.');
    } finally {
      setExporting(false);
    }
  };

  const categoryButton = (filter) => (
    <button
      key={filter.value || 'all'}
      type="button"
      onClick={() => updateFilter(setCategory, filter.value)}
      className={`filter-chip ${category === filter.value ? 'filter-chip-active' : ''}`}
      aria-pressed={category === filter.value}
    >
      {filter.label}
    </button>
  );

  return (
    <div className="workspace-page">
      <ModuleHeading
        eyebrow="MONITOR / SECURITY LOGS"
        title="Security"
        emphasis="logs."
        description="Owner-scoped audit events from endpoint monitoring, threat detection, analysis, authentication, and the API."
        action={(
          <div className={`inline-flex items-center gap-2 text-xs ${connection === 'connected' ? 'text-emerald-400' : 'text-slate-400'}`}>
            {connection === 'connected' ? <Wifi size={15} /> : <WifiOff size={15} />}
            <span>{connection === 'connected' ? 'Live updates connected' : connection === 'connecting' ? 'Connecting to live updates' : 'Live updates disconnected'}</span>
          </div>
        )}
      />

      {error && (
        <div className="data-error" role="alert">
          <AlertTriangle size={17} />
          <span>{error}</span>
          <button type="button" onClick={() => fetchLogs()}>Retry</button>
        </div>
      )}
      {exportError && (
        <div className="data-error" role="status">
          <AlertTriangle size={17} />
          <span>{exportError}</span>
          <button type="button" onClick={() => setExportError('')} aria-label="Dismiss export message"><X size={15} /></button>
        </div>
      )}

      <div className="logs-toolbar">
        <div className="logs-filter-list" role="group" aria-label="Filter logs by category">
          {CATEGORY_FILTERS.map(categoryButton)}
        </div>
        <label className="threat-search logs-search">
          <Search size={15} />
          <input
            type="search"
            placeholder="Search security logs"
            value={search}
            onChange={(event) => updateFilter(setSearch, event.target.value)}
            aria-label="Search security logs"
          />
        </label>
      </div>

      <div className="mb-4 flex flex-wrap items-end gap-3">
        <label className="flex flex-col gap-1 text-[10px] uppercase tracking-widest text-slate-500">
          Severity
          <select
            value={severity}
            onChange={(event) => updateFilter(setSeverity, event.target.value)}
            className="min-w-36 rounded border border-white/10 bg-[#131a2b] px-3 py-2 text-xs text-slate-200 outline-none focus:border-[#b7ff82]/40"
            aria-label="Filter by severity"
          >
            <option value="">All severities</option>
            {SEVERITIES.map((value) => <option key={value} value={value}>{value}</option>)}
          </select>
        </label>
        <label className="flex flex-col gap-1 text-[10px] uppercase tracking-widest text-slate-500">
          From
          <input
            type="date"
            value={fromDate}
            max={toDate || undefined}
            onChange={(event) => updateFilter(setFromDate, event.target.value)}
            className="rounded border border-white/10 bg-[#131a2b] px-3 py-2 text-xs text-slate-200 outline-none focus:border-[#b7ff82]/40"
            aria-label="Filter from date"
          />
        </label>
        <label className="flex flex-col gap-1 text-[10px] uppercase tracking-widest text-slate-500">
          To
          <input
            type="date"
            value={toDate}
            min={fromDate || undefined}
            onChange={(event) => updateFilter(setToDate, event.target.value)}
            className="rounded border border-white/10 bg-[#131a2b] px-3 py-2 text-xs text-slate-200 outline-none focus:border-[#b7ff82]/40"
            aria-label="Filter to date"
          />
        </label>
        <button
          type="button"
          onClick={clearFilters}
          disabled={!activeFilters}
          className="rounded border border-white/10 px-3 py-2 text-xs text-slate-300 transition hover:border-[#b7ff82]/30 hover:text-[#b7ff82] disabled:cursor-not-allowed disabled:opacity-40"
        >
          Clear filters
        </button>
        <button
          type="button"
          onClick={handleExport}
          disabled={exporting}
          className="ml-auto inline-flex items-center gap-2 rounded border border-[#b7ff82]/30 px-3 py-2 text-xs text-[#b7ff82] transition hover:bg-[#b7ff82]/10 disabled:opacity-50"
        >
          <Download size={14} />
          {exporting ? 'Exporting…' : 'Export CSV'}
        </button>
      </div>

      <div className="mb-2 flex items-center justify-between text-[11px] text-slate-500">
        <span>{total.toLocaleString()} matching event{total === 1 ? '' : 's'}</span>
        <span>Times displayed locally; stored in UTC</span>
      </div>

      <div className="bg-[#131a2b] border border-white/[0.05] rounded-xl overflow-hidden p-2 md:p-4">
        <div className="flex flex-col">
          {!loading && logs.map((log) => (
            <button
              key={log.eventId || log._id}
              type="button"
              onClick={() => setSelectedLog(log)}
              className="flex w-full flex-col items-start gap-3 rounded border-b border-white/[0.03] px-4 py-4 text-left transition-colors last:border-0 hover:bg-white/[0.03] focus:outline-none focus-visible:ring-1 focus-visible:ring-[#b7ff82]/50 lg:flex-row lg:items-center lg:gap-6"
            >
              <div className="flex shrink-0 items-center gap-3 font-mono text-xs">
                <span className="w-[66px] text-slate-500">{formatTime(log.occurredAt)}</span>
                <span className="rounded-full bg-emerald-500/10 px-2.5 py-0.5 text-emerald-300">{categoryLabel(log.category)}</span>
                <span className={`rounded-full border px-2.5 py-0.5 ${severityClass(log.severity)}`}>{log.severity}</span>
                {log.sourceKind === 'DEMO' && <span className="rounded border border-violet-400/30 bg-violet-500/10 px-2 py-0.5 text-[9px] text-violet-300">DEMO</span>}
              </div>
              <span className="min-w-0 flex-1 font-mono text-[13px] text-slate-300">
                <span className="mr-2 text-[#b7ff82]">{log.eventType}</span>
                <span className="break-words">{log.description}</span>
              </span>
              <span className="hidden w-[160px] shrink-0 truncate text-right font-mono text-xs text-slate-500 md:block">
                {log.device?.hostName || log.source}
              </span>
            </button>
          ))}
          {loading && (
            <div className="py-12 text-center font-mono text-sm text-slate-500">
              Loading persisted security logs…
            </div>
          )}
          {!loading && logs.length === 0 && (
            <div className="py-12 text-center font-mono text-sm italic text-slate-500">
              {error ? 'Logs are unavailable. Retry the request to reconnect.' : 'No persisted security events match these filters.'}
            </div>
          )}
        </div>
        <div className="flex items-center justify-between border-t border-white/[0.05] px-3 py-3 text-xs">
          <button
            type="button"
            onClick={() => setPage((current) => Math.max(1, current - 1))}
            disabled={page <= 1 || loading}
            className="inline-flex items-center gap-1 text-slate-400 transition hover:text-[#b7ff82] disabled:opacity-30"
          >
            <ChevronLeft size={15} /> Previous
          </button>
          <span className="font-mono text-slate-500">Page {page} of {totalPages}</span>
          <button
            type="button"
            onClick={() => setPage((current) => Math.min(totalPages, current + 1))}
            disabled={page >= totalPages || loading}
            className="inline-flex items-center gap-1 text-slate-400 transition hover:text-[#b7ff82] disabled:opacity-30"
          >
            Next <ChevronRight size={15} />
          </button>
        </div>
      </div>

      {selectedLog && (
        <div className="fixed inset-0 z-[100] flex justify-end bg-black/50" onClick={() => setSelectedLog(null)}>
          <section
            role="dialog"
            aria-modal="true"
            aria-labelledby="security-log-details-title"
            className="h-full w-full max-w-xl overflow-y-auto border-l border-white/10 bg-[#0c1220] p-5 shadow-2xl md:p-7"
            onClick={(event) => event.stopPropagation()}
          >
            <div className="mb-6 flex items-start justify-between gap-4">
              <div>
                <p className="mb-2 font-mono text-[10px] uppercase tracking-[.2em] text-[#b7ff82]">Security event details</p>
                <h2 id="security-log-details-title" className="text-xl font-semibold text-white">{selectedLog.eventType}</h2>
              </div>
              <button
                type="button"
                onClick={() => setSelectedLog(null)}
                className="rounded border border-white/10 p-2 text-slate-400 hover:text-white"
                aria-label="Close event details"
              >
                <X size={17} />
              </button>
            </div>

            {selectedLog.sourceKind === 'DEMO' && (
              <p className="mb-5 rounded border border-violet-400/25 bg-violet-500/10 p-3 text-xs text-violet-200">
                DEMO event. It is not evidence that a real threat or response action occurred.
              </p>
            )}

            <dl className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <div className="sm:col-span-2">
                <dt className="text-[10px] uppercase tracking-widest text-slate-500">Unique event ID</dt>
                <dd className="mt-1 break-all font-mono text-xs text-slate-200">{selectedLog.eventId}</dd>
              </div>
              <div>
                <dt className="text-[10px] uppercase tracking-widest text-slate-500">Timestamp (UTC)</dt>
                <dd className="mt-1 font-mono text-xs text-slate-200">{selectedLog.occurredAt ? new Date(selectedLog.occurredAt).toISOString() : '—'}</dd>
              </div>
              <div>
                <dt className="text-[10px] uppercase tracking-widest text-slate-500">Category / severity</dt>
                <dd className="mt-1 text-xs text-slate-200">{categoryLabel(selectedLog.category)} / {selectedLog.severity}</dd>
              </div>
              <div>
                <dt className="text-[10px] uppercase tracking-widest text-slate-500">Source device</dt>
                <dd className="mt-1 text-xs text-slate-200">{selectedLog.device?.hostName || selectedLog.device?._id || 'Not associated'}</dd>
              </div>
              <div>
                <dt className="text-[10px] uppercase tracking-widest text-slate-500">Source IP</dt>
                <dd className="mt-1 font-mono text-xs text-slate-200">{selectedLog.sourceIP || 'Not available'}</dd>
              </div>
              <div className="sm:col-span-2">
                <dt className="text-[10px] uppercase tracking-widest text-slate-500">Event description</dt>
                <dd className="mt-1 whitespace-pre-wrap text-sm leading-relaxed text-slate-200">{selectedLog.description}</dd>
              </div>
              <div className="sm:col-span-2">
                <dt className="text-[10px] uppercase tracking-widest text-slate-500">Detection method</dt>
                <dd className="mt-1 text-xs text-slate-200">{selectedLog.detectionMethod || 'Not recorded'}</dd>
              </div>
              <div className="sm:col-span-2">
                <dt className="text-[10px] uppercase tracking-widest text-slate-500">AI analysis</dt>
                <dd className="mt-1 whitespace-pre-wrap text-xs leading-relaxed text-slate-200">
                  {selectedLog.category === 'ai_analysis'
                    ? selectedLog.description
                    : selectedLog.details?.aiAnalysis || 'No AI analysis is attached to this event.'}
                </dd>
              </div>
              <div>
                <dt className="text-[10px] uppercase tracking-widest text-slate-500">Confidence score</dt>
                <dd className="mt-1 text-xs text-slate-200">
                  {Number.isFinite(selectedLog.confidenceScore) ? `${selectedLog.confidenceScore}%` : 'Not available'}
                </dd>
              </div>
              <div>
                <dt className="text-[10px] uppercase tracking-widest text-slate-500">Risk score</dt>
                <dd className="mt-1 text-xs text-slate-200">
                  {Number.isFinite(selectedLog.riskScore) ? `${selectedLog.riskScore}/100` : 'Not assessed'}
                </dd>
              </div>
              <div>
                <dt className="text-[10px] uppercase tracking-widest text-slate-500">Response status</dt>
                <dd className="mt-1 text-xs text-slate-200">{String(selectedLog.responseStatus || 'not_applicable').replace(/_/g, ' ')}</dd>
              </div>
              <div>
                <dt className="text-[10px] uppercase tracking-widest text-slate-500">Related incident ID</dt>
                <dd className="mt-1 break-all font-mono text-xs text-slate-200">{selectedLog.relatedIncidentId || 'Not linked'}</dd>
              </div>
            </dl>

            {selectedLog.details && Object.keys(selectedLog.details).length > 0 && (
              <div className="mt-6">
                <h3 className="mb-2 text-[10px] uppercase tracking-widest text-slate-500">Recorded event details</h3>
                <pre className="max-h-72 overflow-auto rounded border border-white/[0.06] bg-black/20 p-3 font-mono text-[11px] leading-relaxed text-slate-300">
                  {JSON.stringify(selectedLog.details, null, 2)}
                </pre>
              </div>
            )}
          </section>
        </div>
      )}
    </div>
  );
}
