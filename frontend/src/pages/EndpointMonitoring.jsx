import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  Check,
  ChevronRight,
  Clock3,
  Copy,
  HardDrive,
  Laptop,
  LoaderCircle,
  MemoryStick,
  Network,
  Plus,
  RefreshCw,
  Search,
  Shield,
  Trash2,
  X
} from 'lucide-react';
import ModuleHeading from '../components/ModuleHeading';
import { api } from '../services/api';
import { connectAuthenticatedSocket } from '../services/socket';
import { useSearchParams } from 'react-router-dom';

function formatBytes(bytes) {
  if (!Number.isFinite(bytes)) return 'Unavailable';
  const units = ['B', 'KB', 'GB', 'TB'];
  let value = bytes;
  let unitIndex = 0;
  while (value >= 1024 && unitIndex < units.length - 1) {
    value /= 1024;
    unitIndex += 1;
  }
  return `${value.toFixed(unitIndex ? 1 : 0)} ${units[unitIndex]}`;
}

function formatPercent(value) {
  return Number.isFinite(value) ? `${value.toFixed(1)}%` : 'Unavailable';
}

function formatUptime(seconds) {
  if (!Number.isFinite(seconds)) return 'Unavailable';
  const days = Math.floor(seconds / 86400);
  const hours = Math.floor((seconds % 86400) / 3600);
  const minutes = Math.floor((seconds % 3600) / 60);
  return `${days ? `${days}d ` : ''}${hours}h ${minutes}m`;
}

function formatDate(value) {
  if (!value) return 'Never';
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? 'Unavailable' : date.toLocaleString();
}

function displayStatus(status) {
  return status === 'online' ? 'Online' : 'Offline';
}

function getObservedName(log) {
  if (log.apiCall) return log.apiCall;
  const message = log.message || '';
  const request = message.match(/\b(?:GET|POST|PUT|PATCH|DELETE)\s+([^\s]+)/i);
  if (request) return request[1];
  const route = message.match(/\/[A-Za-z0-9_./-]+/);
  return route ? route[0] : 'Other backend activity';
}

function getObservedSignal(log) {
  return log.isAnomaly || log.severity === 'critical' || log.severity === 'warning' ? 'Anomaly' : 'Traffic';
}

function getObservedTime(log) {
  const timestamp = log.timestamp || log.ingestedAt;
  if (timestamp) return new Date(timestamp).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
  return log.time || '—';
}

function StatCard({ label, value, note, icon, tone }) {
  return (
    <article className={`endpoint-stat endpoint-stat-${tone}`}>
      <div className="endpoint-stat-label"><span>{label}</span>{React.createElement(icon, { size: 16 })}</div>
      <strong>{value}</strong>
      <small>{note}</small>
    </article>
  );
}

export default function EndpointMonitoring() {
  const [searchParams] = useSearchParams();
  const [devices, setDevices] = useState([]);
  const [summary, setSummary] = useState({ total: 0, online: 0, offline: 0, securityAlerts: 0 });
  const [selectedId, setSelectedId] = useState('');
  const [selectedDevice, setSelectedDevice] = useState(null);
  const [history, setHistory] = useState([]);
  const [securityEvents, setSecurityEvents] = useState([]);
  const [endpointEvents, setEndpointEvents] = useState([]);
  const [threatAlerts, setThreatAlerts] = useState([]);
  const [liveActivity, setLiveActivity] = useState([]);
  const [activityLogs, setActivityLogs] = useState([]);
  const [activityQuery, setActivityQuery] = useState('');
  const [activityFilter, setActivityFilter] = useState('All signals');
  const [loading, setLoading] = useState(true);
  const [detailLoading, setDetailLoading] = useState(false);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState('');
  const [query, setQuery] = useState('');
  const [showEnrollment, setShowEnrollment] = useState(false);
  const [enrollmentCode, setEnrollmentCode] = useState(null);
  const [enrollmentLoading, setEnrollmentLoading] = useState(false);
  const [enrollmentError, setEnrollmentError] = useState('');
  const [copied, setCopied] = useState(false);
  const selectedIdRef = useRef('');

  const loadDevices = useCallback(async (showSpinner = false) => {
    if (showSpinner) setLoading(true);
    setError('');
    try {
      const [deviceList, deviceSummary] = await Promise.all([
        api.get('/devices'),
        api.get('/devices/summary')
      ]);
      const items = Array.isArray(deviceList) ? deviceList : [];
      setDevices(items);
      setSummary(deviceSummary);
      if (selectedIdRef.current && !items.some((device) => device._id === selectedIdRef.current)) {
        setSelectedId('');
        setSelectedDevice(null);
        setHistory([]);
        setSecurityEvents([]);
        setEndpointEvents([]);
        setThreatAlerts([]);
      }
    } catch (requestError) {
      setError(requestError.message || 'Registered devices could not be loaded.');
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }, []);

  const loadDeviceDetails = useCallback(async (deviceId) => {
    setDetailLoading(true);
    setError('');
    try {
      const [device, deviceHistory, events, observedEvents, alerts] = await Promise.all([
        api.get(`/devices/${deviceId}`),
        api.get(`/devices/${deviceId}/history?limit=8`),
        api.get(`/devices/${deviceId}/security-events?limit=20`),
        api.get(`/threats/events?device=${encodeURIComponent(deviceId)}&limit=20`),
        api.get(`/threats?device=${encodeURIComponent(deviceId)}&limit=20`)
      ]);
      setSelectedDevice(device);
      setHistory(Array.isArray(deviceHistory) ? deviceHistory : []);
      setSecurityEvents(Array.isArray(events) ? events : []);
      setEndpointEvents(Array.isArray(observedEvents?.items) ? observedEvents.items : []);
      setThreatAlerts(Array.isArray(alerts?.items) ? alerts.items : []);
    } catch (requestError) {
      setError(requestError.message || 'Device details could not be loaded.');
    } finally {
      setDetailLoading(false);
    }
  }, []);

  useEffect(() => {
    selectedIdRef.current = selectedId;
  }, [selectedId]);

  useEffect(() => {
    loadDevices(true);
  }, [loadDevices]);

  useEffect(() => {
    const linkedDeviceId = searchParams.get('device');
    if (linkedDeviceId) setSelectedId(linkedDeviceId);
  }, [searchParams]);

  useEffect(() => {
    if (selectedId) loadDeviceDetails(selectedId);
  }, [selectedId, loadDeviceDetails]);

  useEffect(() => {
    const socket = connectAuthenticatedSocket();
    const refresh = () => loadDevices();
    const appendActivity = (activity) => {
      setLiveActivity((current) => [activity, ...current].slice(0, 100));
    };

    socket.on('new_log', (log) => {
      setActivityLogs((current) => [log, ...current].slice(0, 500));
    });
    socket.on('device:registered', (update) => {
      appendActivity({
        type: 'Device registered',
        message: `${update.device?.hostName || 'Device'} is registered and awaiting its first heartbeat.`,
        timestamp: update.device?.registeredAt || new Date().toISOString()
      });
      refresh();
    });
    socket.on('device:online', (update) => {
      appendActivity({
        type: 'Device connected',
        message: `${update.deviceId} reported an authenticated heartbeat.`,
        timestamp: update.lastHeartbeat || new Date().toISOString()
      });
      setDevices((current) => current.map((device) =>
        device._id === update.deviceId
          ? { ...device, status: 'online', lastHeartbeat: update.lastHeartbeat }
          : device
      ));
      if (selectedIdRef.current === update.deviceId) {
        setSelectedDevice((current) => current && ({ ...current, status: 'online', lastHeartbeat: update.lastHeartbeat }));
      }
      loadDevices();
    });
    socket.on('device:offline', (update) => {
      appendActivity({
        type: update.removed ? 'Device unregistered' : 'Device disconnected',
        message: update.removed
          ? `${update.deviceId} was removed from monitoring.`
          : `${update.deviceId} missed the 90-second heartbeat timeout.`,
        timestamp: update.lastHeartbeat || new Date().toISOString()
      });
      if (update.removed) {
        setDevices((current) => current.filter((device) => device._id !== update.deviceId));
        if (selectedIdRef.current === update.deviceId) {
          setSelectedId('');
          setSelectedDevice(null);
          setHistory([]);
          setSecurityEvents([]);
          setEndpointEvents([]);
          setThreatAlerts([]);
        }
      } else {
        setDevices((current) => current.map((device) =>
          device._id === update.deviceId
            ? { ...device, status: 'offline', lastHeartbeat: update.lastHeartbeat }
            : device
        ));
        if (selectedIdRef.current === update.deviceId) {
          setSelectedDevice((current) => current && ({ ...current, status: 'offline' }));
        }
      }
      loadDevices();
    });
    socket.on('device:heartbeat', (update) => {
      appendActivity({
        type: 'Heartbeat received',
        message: `Authenticated heartbeat received from ${update.deviceId}.`,
        timestamp: update.lastHeartbeat || new Date().toISOString()
      });
      setDevices((current) => current.map((device) =>
        device._id === update.deviceId ? { ...device, lastHeartbeat: update.lastHeartbeat } : device
      ));
      if (selectedIdRef.current === update.deviceId) {
        setSelectedDevice((current) => current && ({
          ...current,
          status: 'online',
          lastHeartbeat: update.lastHeartbeat
        }));
      }
    });
    socket.on('device:telemetry', (update) => {
      setDevices((current) => current.map((device) =>
        device._id === update.deviceId ? { ...device, latestTelemetry: update.telemetry } : device
      ));
      if (selectedIdRef.current === update.deviceId) {
        setSelectedDevice((current) => current && ({ ...current, latestTelemetry: update.telemetry }));
      }
    });
    socket.on('device:security-event', (event) => {
      const eventDeviceId = String(event.device?._id || event.device || event.deviceId || '');
      if (event.eventType) {
        appendActivity({
          type: event.eventType,
          message: event.message || event.eventType,
          timestamp: event.occurredAt || new Date().toISOString()
        });
      }
      if (selectedIdRef.current === eventDeviceId && event.eventType) {
        const isEndpointEvent = ['process', 'network', 'login', 'file', 'malware', 'behaviour'].includes(event.category);
        const setter = isEndpointEvent ? setEndpointEvents : setSecurityEvents;
        setter((current) => [event, ...current.filter((item) => item._id !== event._id)].slice(0, 20));
      }
      loadDevices();
    });
    const updateThreats = (threat) => {
      const threatDeviceId = String(threat.device?._id || threat.device || '');
      if (selectedIdRef.current === threatDeviceId) {
        setThreatAlerts((current) => [
          threat,
          ...current.filter((item) => item._id !== threat._id)
        ].slice(0, 20));
      }
    };
    socket.on('threat:detected', updateThreats);
    socket.on('threat:updated', updateThreats);
    socket.on('connect_error', (socketError) => {
      if (socketError.message.toLowerCase().includes('authentication')) {
        setError('Your live device session has expired. Sign in again to continue monitoring.');
      }
    });
    return () => socket.disconnect();
  }, [loadDevices]);

  const visibleDevices = useMemo(() => {
    const search = query.trim().toLowerCase();
    if (!search) return devices;
    return devices.filter((device) =>
      [device.hostName, device.osName, device.osVersion, device._id]
        .some((value) => String(value || '').toLowerCase().includes(search))
    );
  }, [devices, query]);

  const observedEndpoints = useMemo(() => {
    const observed = new Map();
    activityLogs.forEach((log) => {
      const name = getObservedName(log);
      const signal = getObservedSignal(log);
      const parsedTime = new Date(log.timestamp || log.ingestedAt || 0).getTime();
      const current = observed.get(name);
      if (!current) {
        observed.set(name, { name, count: 1, signal, lastSeen: getObservedTime(log), latest: parsedTime });
      } else {
        current.count += 1;
        if (parsedTime >= current.latest) {
          current.signal = signal;
          current.lastSeen = getObservedTime(log);
          current.latest = parsedTime;
        }
      }
    });
    return [...observed.values()].sort((a, b) => b.latest - a.latest || b.count - a.count);
  }, [activityLogs]);

  const filteredObservedEndpoints = observedEndpoints.filter((endpoint) => {
    const matchesQuery = endpoint.name.toLowerCase().includes(activityQuery.trim().toLowerCase());
    const matchesFilter = activityFilter === 'All signals' || endpoint.signal === 'Anomaly';
    return matchesQuery && matchesFilter;
  });

  const openEnrollment = async () => {
    setShowEnrollment(true);
    setEnrollmentCode(null);
    setEnrollmentError('');
    setCopied(false);
    setEnrollmentLoading(true);
    try {
      setEnrollmentCode(await api.post('/devices/enrollment-codes'));
    } catch (requestError) {
      setEnrollmentError(requestError.message || 'An enrollment code could not be generated.');
    } finally {
      setEnrollmentLoading(false);
    }
  };

  const copyCode = async () => {
    if (!enrollmentCode?.code) return;
    try {
      await navigator.clipboard.writeText(enrollmentCode.code);
      setCopied(true);
    } catch {
      setEnrollmentError('Clipboard access is unavailable. Select and copy the code manually.');
    }
  };

  const refreshSelected = async () => {
    setRefreshing(true);
    await loadDevices();
    if (selectedId) await loadDeviceDetails(selectedId);
  };

  const unregisterDevice = async () => {
    if (!selectedId || !window.confirm('Unregister this device and remove its stored telemetry and security event history?')) return;
    try {
      await api.delete(`/devices/${selectedId}`);
      setSelectedId('');
      setSelectedDevice(null);
      setHistory([]);
      setSecurityEvents([]);
      setEndpointEvents([]);
      setThreatAlerts([]);
      await loadDevices();
    } catch (requestError) {
      setError(requestError.message || 'The device could not be unregistered.');
    }
  };

  const telemetry = selectedDevice?.latestTelemetry;

  return (
    <div className="workspace-page">
      <ModuleHeading
        eyebrow="MONITOR / WINDOWS ENDPOINTS"
        title="Endpoint"
        emphasis="monitoring."
        description="Live health and defensive security status from devices you explicitly enroll."
        action={
          <button type="button" className="endpoint-primary-button" onClick={openEnrollment}>
            <Plus size={15} /> Register New Device
          </button>
        }
      />

      {error && (
        <div className="data-error" role="alert">
          <AlertTriangle size={17} />
          <span>{error}</span>
          <button type="button" onClick={() => loadDevices(true)}>Retry</button>
        </div>
      )}

      <section className="endpoint-stats" aria-label="Registered device summary">
        <StatCard label="Registered devices" value={loading ? '—' : summary.total} note="Devices owned by your account" icon={Laptop} tone="lime" />
        <StatCard label="Online devices" value={loading ? '—' : summary.online} note="Heartbeat received within 90 seconds" icon={Activity} tone="mint" />
        <StatCard label="Offline devices" value={loading ? '—' : summary.offline} note="No recent heartbeat" icon={Clock3} tone="muted" />
        <StatCard label="Security alerts" value={loading ? '—' : summary.securityAlerts} note="Unresolved evidence-backed detections" icon={Shield} tone="alert" />
      </section>

      <section className="dashboard-panel endpoint-panel">
        <div className="panel-heading endpoint-panel-heading">
          <div>
            <h2>Live endpoint activity</h2>
            <p>Authenticated device connections, 30-second heartbeats, and endpoint events received in this session.</p>
          </div>
          <Activity size={16} className="endpoint-panel-icon" />
        </div>
        {liveActivity.length === 0 ? (
          <div className="endpoint-state">Waiting for live device activity. Registration alone does not mark a device Online.</div>
        ) : (
          <div className="endpoint-events-list">
            {liveActivity.slice(0, 10).map((activity, index) => (
              <article className="endpoint-event" key={`${activity.type}-${activity.timestamp}-${index}`}>
                <div className="endpoint-event-marker"><Clock3 size={13} /></div>
                <div>
                  <div className="endpoint-event-heading"><strong>{activity.type}</strong></div>
                  <p>{activity.message}</p>
                  <small>{formatDate(activity.timestamp)}</small>
                </div>
              </article>
            ))}
          </div>
        )}
      </section>

      <section className="dashboard-panel endpoint-panel">
        <div className="panel-heading endpoint-panel-heading">
          <div>
            <h2>Registered devices</h2>
            <p>Telemetry and status update automatically while an agent is connected.</p>
          </div>
          <div className="endpoint-toolbar">
            <label className="threat-search endpoint-search">
              <Activity size={15} />
              <input
                type="search"
                placeholder="Search devices"
                value={query}
                onChange={(event) => setQuery(event.target.value)}
                aria-label="Search registered devices"
              />
            </label>
            <button type="button" className="endpoint-icon-button" onClick={refreshSelected} disabled={refreshing} aria-label="Refresh device information">
              <RefreshCw size={15} className={refreshing ? 'endpoint-spin' : ''} />
            </button>
          </div>
        </div>

        {loading ? (
          <div className="endpoint-state"><LoaderCircle size={20} className="endpoint-spin" /> Loading registered devices…</div>
        ) : devices.length === 0 ? (
          <div className="endpoint-empty-state">
            <div className="endpoint-empty-icon"><Laptop size={22} /></div>
            <h3>No devices registered</h3>
            <p>Create a temporary enrollment code, then enroll your Windows laptop with the ZeroShield Agent.</p>
            <button type="button" className="endpoint-primary-button" onClick={openEnrollment}>
              <Plus size={15} /> Register Device
            </button>
          </div>
        ) : visibleDevices.length === 0 ? (
          <div className="endpoint-state">No registered devices match this search.</div>
        ) : (
          <div className="endpoint-table-wrap">
            <table className="endpoint-table endpoint-device-table">
              <thead>
                <tr>
                  <th>Device name / ID</th><th>Operating system</th><th>CPU</th><th>RAM</th><th>Disk</th><th>Network</th><th>Status</th><th>Last seen</th>
                </tr>
              </thead>
              <tbody>
                {visibleDevices.map((device) => {
                  const current = device.latestTelemetry;
                  return (
                    <tr key={device._id} className={selectedId === device._id ? 'endpoint-row-selected' : ''}>
                      <td>
                        <button type="button" className="endpoint-device-link" onClick={() => setSelectedId(device._id)}>
                          <Laptop size={15} />
                          <span><strong>{device.hostName}</strong><small>{device._id}</small></span>
                          <ChevronRight size={13} />
                        </button>
                      </td>
                      <td>{device.osName}<small className="endpoint-cell-subtitle">{device.osVersion}</small></td>
                      <td>{formatPercent(current?.cpuPercent)}</td>
                      <td>{formatPercent(current?.memoryUsagePercent)}</td>
                      <td>{formatPercent(current?.diskUsagePercent)}</td>
                      <td><span className={`endpoint-network-status endpoint-network-${current?.networkStatus || 'unknown'}`}><i />{current?.networkStatus || 'Unknown'}</span></td>
                      <td><span className={`endpoint-status endpoint-status-${device.status}`}>{displayStatus(device.status)}</span></td>
                      <td>{formatDate(device.lastHeartbeat)}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {selectedId && (
        <section className="endpoint-details-grid">
          <div className="dashboard-panel endpoint-panel endpoint-details-panel">
            <div className="panel-heading endpoint-panel-heading">
              <div>
                <p className="eyebrow"><span className="eyebrow-line" /> DEVICE DETAILS</p>
                <h2>{selectedDevice?.hostName || 'Loading device…'}</h2>
                {selectedDevice && <p>{selectedDevice._id}</p>}
              </div>
              <div className="endpoint-toolbar">
                <button type="button" className="endpoint-icon-button endpoint-remove-button" onClick={unregisterDevice} aria-label="Unregister device" title="Unregister device">
                  <Trash2 size={15} />
                </button>
                <button type="button" className="endpoint-icon-button" onClick={() => loadDeviceDetails(selectedId)} disabled={detailLoading} aria-label="Refresh selected device">
                  <RefreshCw size={15} className={detailLoading ? 'endpoint-spin' : ''} />
                </button>
              </div>
            </div>

            {detailLoading && !selectedDevice ? (
              <div className="endpoint-state"><LoaderCircle size={20} className="endpoint-spin" /> Loading device details…</div>
            ) : selectedDevice && (
              <>
                <div className="endpoint-meta-grid">
                  <div><span>Operating system</span><strong>{selectedDevice.osName} {selectedDevice.osVersion}</strong></div>
                  <div><span>Architecture</span><strong>{selectedDevice.architecture}</strong></div>
                  <div><span>Agent version</span><strong>{selectedDevice.agentVersion}</strong></div>
                  <div><span>Registered</span><strong>{formatDate(selectedDevice.registeredAt)}</strong></div>
                  <div><span>Last heartbeat</span><strong>{formatDate(selectedDevice.lastHeartbeat)}</strong></div>
                  <div><span>Agent status</span><strong className={`endpoint-status-text endpoint-status-text-${selectedDevice.status}`}>{displayStatus(selectedDevice.status)}</strong></div>
                  <div><span>System uptime</span><strong>{formatUptime(telemetry?.uptimeSeconds)}</strong></div>
                  <div><span>Logical CPUs</span><strong>{Number.isFinite(telemetry?.logicalCpuCount) ? telemetry.logicalCpuCount : 'Unavailable'}</strong></div>
                  <div><span>Last boot</span><strong>{telemetry?.lastBootTime ? formatDate(telemetry.lastBootTime) : 'Unavailable'}</strong></div>
                </div>

                <div className="endpoint-health-grid">
                  <div className="endpoint-health-card"><Activity size={16} /><span>CPU</span><strong>{formatPercent(telemetry?.cpuPercent)}</strong></div>
                  <div className="endpoint-health-card"><MemoryStick size={16} /><span>Memory</span><strong>{formatPercent(telemetry?.memoryUsagePercent)}</strong><small>{telemetry ? `${formatBytes(telemetry.memoryUsedBytes)} used / ${formatBytes(telemetry.memoryTotalBytes)} total` : 'Unavailable'}</small></div>
                  <div className="endpoint-health-card"><HardDrive size={16} /><span>System disk</span><strong>{formatPercent(telemetry?.diskUsagePercent)}</strong><small>{telemetry ? `${formatBytes(telemetry.diskUsedBytes)} used / ${formatBytes(telemetry.diskTotalBytes)} total` : 'Unavailable'}</small></div>
                  <div className="endpoint-health-card"><Network size={16} /><span>Network</span><strong>{telemetry?.networkStatus || 'Unknown'}</strong></div>
                  <div className="endpoint-health-card"><Shield size={16} /><span>Defender real-time</span><strong>{telemetry?.defenderRealTimeProtection || 'Unavailable'}</strong><small>Available: {telemetry?.defenderAvailable === true ? 'Yes' : telemetry?.defenderAvailable === false ? 'No' : 'Unavailable'}</small></div>
                  <div className="endpoint-health-card"><Shield size={16} /><span>Firewall</span><strong>{telemetry?.firewallStatus || 'Unavailable'}</strong><small>{telemetry?.firewallProfiles?.length ? telemetry.firewallProfiles.map((profile) => `${profile.name}: ${profile.enabled ? 'On' : 'Off'}`).join(' · ') : 'Profiles unavailable'}</small></div>
                  <div className="endpoint-health-card"><Shield size={16} /><span>Failed logons · 10m</span><strong>{telemetry?.securityEventLogAvailable === true && Number.isFinite(telemetry.failedLogonCount10m) ? telemetry.failedLogonCount10m : 'Unavailable'}</strong><small>Windows Security event log</small></div>
                </div>

                <div className="endpoint-subsection">
                  <h3>Network interfaces</h3>
                  {!telemetry?.networkInterfaces?.length ? (
                    <p className="endpoint-muted">No interface details have been reported.</p>
                  ) : telemetry.networkInterfaces.map((networkInterface) => (
                    <div className="endpoint-interface" key={networkInterface.name}>
                      <strong>{networkInterface.name} · {networkInterface.status || 'Unknown'}</strong>
                      <span>{networkInterface.addresses.map((address) => `${address.address} (${address.family})`).join(', ') || 'No IP address reported'}</span>
                    </div>
                  ))}
                </div>

                <div className="endpoint-subsection">
                  <h3>Running processes {Array.isArray(telemetry?.processes) ? `(${telemetry.processes.length} reported)` : ''}</h3>
                  {telemetry?.processes === null || telemetry?.processes === undefined ? (
                    <p className="endpoint-muted">Process telemetry is unavailable.</p>
                  ) : telemetry.processes.length === 0 ? (
                    <p className="endpoint-muted">No process records were reported.</p>
                  ) : (
                    <div className="endpoint-table-wrap">
                      <table className="endpoint-table">
                        <thead><tr><th>Process</th><th>PID</th><th>CPU</th><th>Memory</th><th>Started</th></tr></thead>
                        <tbody>
                          {telemetry.processes.slice(0, 20).map((process) => (
                            <tr key={`${process.processId}-${process.name}`}>
                              <td>{process.name}</td>
                              <td>{process.processId}</td>
                              <td>{formatPercent(process.cpuPercent)}</td>
                              <td>{formatBytes(process.memoryBytes)}</td>
                              <td>{formatDate(process.startedAt)}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                  <p className="endpoint-muted">Only process names, IDs, resource use, and start times are collected; command lines and file contents are not.</p>
                </div>

                <div className="endpoint-subsection">
                  <h3>Recent telemetry history</h3>
                  {history.length === 0 ? (
                    <p className="endpoint-muted">No historical samples are available yet.</p>
                  ) : (
                    <div className="endpoint-history-list">
                      {history.map((sample) => (
                        <div key={sample._id}>
                          <span>{formatDate(sample.recordedAt)}</span>
                          <span>CPU {formatPercent(sample.cpuPercent)}</span>
                          <span>RAM {formatPercent(sample.memoryUsagePercent)}</span>
                          <span>Disk {formatPercent(sample.diskUsagePercent)}</span>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              </>
            )}
          </div>

          <div className="dashboard-panel endpoint-panel endpoint-events-panel">
            <div className="panel-heading">
              <div><h2>Endpoint activity</h2><p>Security events and evidence-backed detections from this device.</p></div>
              <Shield size={16} className="endpoint-panel-icon" />
            </div>
            <div className="endpoint-subsection">
              <h3>AI detections</h3>
              {threatAlerts.length === 0 ? (
                <p className="endpoint-muted">No evidence-backed endpoint detections have been generated.</p>
              ) : (
                <div className="endpoint-events-list">
                  {threatAlerts.map((alert) => (
                    <article className="endpoint-event" key={alert._id}>
                      <div className={`endpoint-event-marker endpoint-event-${String(alert.severity || 'info').toLowerCase()}`}><AlertTriangle size={13} /></div>
                      <div>
                        <div className="endpoint-event-heading">
                          <strong>{alert.title}</strong>
                          <span className="endpoint-event-status">{alert.severity} · {alert.sourceKind || 'LIVE'}</span>
                        </div>
                        <p>{alert.explanation}</p>
                        <small>{formatDate(alert.detectedAt)}</small>
                      </div>
                    </article>
                  ))}
                </div>
              )}
            </div>
            <div className="endpoint-subsection">
              <h3>Latest endpoint events</h3>
              {securityEvents.length === 0 && endpointEvents.length === 0 ? (
              <div className="endpoint-events-empty"><Check size={17} /><span>No security events have been reported for this device.</span></div>
              ) : (
              <div className="endpoint-events-list">
                {[...securityEvents, ...endpointEvents]
                  .sort((left, right) => new Date(right.occurredAt || 0) - new Date(left.occurredAt || 0))
                  .slice(0, 20)
                  .map((event) => (
                  <article className="endpoint-event" key={event._id || `${event.eventType}-${event.occurredAt}`}>
                    <div className={`endpoint-event-marker endpoint-event-${event.severity || 'info'}`}><Shield size={13} /></div>
                    <div>
                      <div className="endpoint-event-heading">
                        <strong>{event.source || 'Windows endpoint'}</strong>
                        <span className={`endpoint-event-status endpoint-event-status-${event.status || event.severity || 'info'}`}>{event.eventType}</span>
                      </div>
                      <p>{event.message || `${event.eventType}${event.payload?.processName ? `: ${event.payload.processName}` : ''}`}</p>
                      <small>{formatDate(event.occurredAt)}</small>
                    </div>
                  </article>
                ))}
              </div>
              )}
            </div>
          </div>
        </section>
      )}

      <details className="dashboard-panel endpoint-panel endpoint-observed-panel">
        <summary className="endpoint-observed-summary">
          <div>
            <h2>Observed backend activity</h2>
            <p>Live route/action events from the backend, separate from registered Windows devices.</p>
          </div>
          <ChevronRight size={15} />
        </summary>
        <div className="endpoint-observed-toolbar">
          <div className="endpoint-filters" role="group" aria-label="Filter backend activity signals">
            {['All signals', 'Anomaly'].map((option) => (
              <button
                key={option}
                type="button"
                onClick={() => setActivityFilter(option)}
                className={`filter-chip${activityFilter === option ? ' filter-chip-active' : ''}`}
              >
                {option}
              </button>
            ))}
          </div>
          <label className="threat-search endpoint-search">
            <Search size={15} />
            <input
              type="search"
              placeholder="Search observed routes"
              value={activityQuery}
              onChange={(event) => setActivityQuery(event.target.value)}
              aria-label="Search observed backend routes"
            />
          </label>
        </div>
        <div className="endpoint-table-wrap">
          <table className="endpoint-table endpoint-activity-table">
            <thead><tr><th>Observed route / action</th><th>Events</th><th>Latest signal</th><th>Last seen</th></tr></thead>
            <tbody>
              {filteredObservedEndpoints.map((endpoint) => (
                <tr key={endpoint.name}>
                  <td><span className="endpoint-name"><Activity size={15} />{endpoint.name}</span></td>
                  <td>{endpoint.count.toLocaleString()}</td>
                  <td><span className={`endpoint-signal${endpoint.signal === 'Anomaly' ? ' endpoint-signal-alert' : ''}`}>{endpoint.signal}</span></td>
                  <td><span className="endpoint-last-seen"><Clock3 size={13} />{endpoint.lastSeen}</span></td>
                </tr>
              ))}
              {!filteredObservedEndpoints.length && (
                <tr><td colSpan="4" className="endpoint-empty">{activityQuery ? 'No routes match your search.' : 'No live backend endpoint activity has arrived yet.'}</td></tr>
              )}
            </tbody>
          </table>
        </div>
      </details>

      {showEnrollment && (
        <div className="endpoint-modal-backdrop" role="presentation" onMouseDown={(event) => {
          if (event.target === event.currentTarget) setShowEnrollment(false);
        }}>
          <section className="endpoint-enrollment-modal" role="dialog" aria-modal="true" aria-labelledby="endpoint-enrollment-title">
            <button type="button" className="endpoint-modal-close" onClick={() => setShowEnrollment(false)} aria-label="Close enrollment dialog"><X size={17} /></button>
            <p className="eyebrow"><span className="eyebrow-line" /> SECURE DEVICE ENROLLMENT</p>
            <h2 id="endpoint-enrollment-title">Register a Windows device</h2>
            <p className="endpoint-modal-intro">This one-time code is tied to your account, expires in 10 minutes, and can only be used once. Keep it private.</p>
            {enrollmentLoading ? (
              <div className="endpoint-state"><LoaderCircle size={19} className="endpoint-spin" /> Creating enrollment code…</div>
            ) : enrollmentCode ? (
              <>
                <div className="endpoint-code-row">
                  <code>{enrollmentCode.code}</code>
                  <button type="button" className="endpoint-icon-button" onClick={copyCode} aria-label="Copy enrollment code">
                    {copied ? <Check size={15} /> : <Copy size={15} />}
                  </button>
                </div>
                <p className="endpoint-code-expiry">Expires {formatDate(enrollmentCode.expiresAt)} · Shown only once</p>
                <div className="endpoint-install-steps">
                  <strong>On your Windows 10/11 device</strong>
                  <code>cd agent</code>
                  <code>node .\index.js enroll --api-url https://your-zeroshield-host/api</code>
                  <span>For local development on this PC, use <code>http://127.0.0.1:3000/api</code>. The agent will prompt for the code, then store its credential using Windows DPAPI.</span>
                  <span>After enrollment, run <code>.\install.ps1</code> to install the visible user-logon task. Use <code>.\stop.ps1</code> to stop it.</span>
                </div>
              </>
            ) : (
              <div className="endpoint-modal-error" role="alert">{enrollmentError || 'Enrollment code unavailable.'}</div>
            )}
            {enrollmentError && enrollmentCode && <div className="endpoint-modal-error" role="alert">{enrollmentError}</div>}
            <div className="endpoint-modal-footer">
              {enrollmentCode && <span>Enrollment codes are never stored in plaintext.</span>}
              <button type="button" className="endpoint-secondary-button" onClick={() => setShowEnrollment(false)}>Close</button>
            </div>
          </section>
        </div>
      )}
    </div>
  );
}
