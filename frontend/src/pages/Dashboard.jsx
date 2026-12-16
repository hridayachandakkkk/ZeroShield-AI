import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  Activity,
  ArrowDownRight,
  ArrowRight,
  ArrowUpRight,
  AlertTriangle,
  CircleCheck,
  Search,
  Server,
  Shield,
  Wifi,
} from 'lucide-react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { api } from '../services/api';
import { connectAuthenticatedSocket } from '../services/socket';
import { getEndpointMetricSeries } from '../lib/endpointDashboardMetrics';

const chartTooltip = {
  contentStyle: {
    background: '#101510',
    border: '1px solid rgba(255,255,255,.12)',
    borderRadius: '12px',
    color: '#f5f7f4',
    fontSize: '12px',
  },
  labelStyle: { color: '#a4ada3', marginBottom: 4 },
  itemStyle: { color: '#b7ff82' },
};

function MetricCard({ label, value, note, icon: Icon, tone = 'green', trend }) {
  return (
    <article className={`metric-card metric-${tone}`}>
      <div className="metric-topline">
        <span>{label}</span>
        {React.createElement(Icon, { size: 17, strokeWidth: 1.6 })}
      </div>
      <div className="metric-value">{value}</div>
      <div className="metric-note">
        {trend && <span className="metric-trend"><ArrowDownRight size={13} /> {trend}</span>}
        <span>{note}</span>
      </div>
    </article>
  );
}

function ChartPanel({ title, subtitle, children, className = '' }) {
  return (
    <section className={`dashboard-panel ${className}`}>
      <div className="panel-heading">
        <div>
          <h2>{title}</h2>
          <p>{subtitle}</p>
        </div>
        <span className="panel-menu-dot" aria-hidden="true">···</span>
      </div>
      {children}
    </section>
  );
}

export default function Dashboard() {
  const [devices, setDevices] = useState([]);
  const [summary, setSummary] = useState({ total: 0, online: 0, offline: 0, securityAlerts: 0 });
  const [threats, setThreats] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [search, setSearch] = useState('');
  const [chartsReady, setChartsReady] = useState(false);

  useEffect(() => {
    if (loading) return undefined;
    const frame = window.requestAnimationFrame(() => setChartsReady(true));
    return () => window.cancelAnimationFrame(frame);
  }, [loading]);

  const fetchData = useCallback(async (showLoading = true) => {
    if (showLoading) {
      setLoading(true);
      setChartsReady(false);
    }
    setError('');
    try {
      const [deviceData, deviceSummary, threatsData] = await Promise.all([
        api.get('/devices'),
        api.get('/devices/summary'),
        api.get('/threats?limit=50')
      ]);
      setDevices(Array.isArray(deviceData) ? deviceData : []);
      setSummary(deviceSummary);
      setThreats(Array.isArray(threatsData) ? threatsData : Array.isArray(threatsData?.items) ? threatsData.items : []);
    } catch (err) {
      console.error('Failed to load dashboard data:', err);
      setError(err.message || 'Dashboard data could not be loaded.');
    } finally {
      if (showLoading) setLoading(false);
    }
  }, []);

  useEffect(() => {
    fetchData();
  }, [fetchData]);

  useEffect(() => {
    const socket = connectAuthenticatedSocket();
    const refresh = () => fetchData(false);
    socket.on('device:registered', refresh);
    socket.on('device:online', refresh);
    socket.on('device:offline', refresh);
    socket.on('device:heartbeat', (update) => {
      setDevices((current) => current.map((device) =>
        device._id === update.deviceId
          ? { ...device, status: 'online', lastHeartbeat: update.lastHeartbeat }
          : device
      ));
    });
    socket.on('device:telemetry', (update) => {
      setDevices((current) => current.map((device) =>
        device._id === update.deviceId ? { ...device, latestTelemetry: update.telemetry } : device
      ));
    });
    socket.on('threat:detected', refresh);
    socket.on('threat:updated', refresh);
    socket.on('connect_error', (socketError) => {
      if (socketError.message.toLowerCase().includes('authentication')) {
        setError('Your live dashboard session has expired. Sign in again to continue.');
      }
    });
    return () => socket.disconnect();
  }, [fetchData]);

  const riskScore = threats.reduce((highest, threat) => Math.max(highest, Number(threat.riskScore) || 0), 0);
  const activeAlerts = Number.isFinite(summary.securityAlerts)
    ? summary.securityAlerts
    : threats.filter((threat) => ['New', 'Open', 'Investigating', 'Contained', 'Under Investigation'].includes(threat.status)).length;
  const monitoredEndpoints = summary.total;
  const status = loading ? 'Loading' : error ? 'Unavailable' : 'Online';
  const deviceMetrics = getEndpointMetricSeries(devices);
  const connectivityData = [
    { state: 'Online', devices: summary.online },
    { state: 'Offline', devices: summary.offline }
  ];
  const riskTrendData = threats.slice(0, 10).reverse().map((threat) => ({
    day: new Date(threat.detectedAt).toLocaleDateString(),
    score: Number(threat.riskScore) || 0
  }));

  const filteredThreats = useMemo(() => {
    const query = search.trim().toLowerCase();
    if (!query) return threats;
    return threats.filter((threat) =>
      [threat.name, threat.title, threat.desc, threat.explanation, threat.ip, threat.status]
        .some((value) => String(value || '').toLowerCase().includes(query)),
    );
  }, [search, threats]);

  return (
    <div className="workspace-page dashboard-page">
      <section className="dashboard-hero">
        <div className="hero-glow" aria-hidden="true" />
        <div className="hero-contours" aria-hidden="true" />
        <div className="hero-side-note">
          <span className="live-indicator" />
          <span>LIVE DEFENSE</span>
          <span className="hero-side-rule" />
          <span>THREAT INTELLIGENCE<br />IN REAL TIME</span>
        </div>
        <div className="hero-content">
          <p className="eyebrow"><span className="eyebrow-line" /> SECURITY OPERATIONS / OVERVIEW</p>
          <h1>Security.<br /><span>In motion.</span></h1>
          <div className="hero-bottom">
            <p>AI-powered protection for your infrastructure.<br className="hidden sm:block" /> See what’s happening across your environment.</p>
            <Link to="/app/threats" className="hero-link">
              Explore detections <ArrowRight size={15} />
            </Link>
          </div>
        </div>
        <div className="hero-status-card">
          <div className="hero-status-icon"><Shield size={17} /></div>
          <div>
            <span>Protection status</span>
            <strong><i /> {status}</strong>
          </div>
          <span className="hero-status-arrow"><ArrowUpRight size={15} /></span>
        </div>
        <div className="hero-index">01 <span>/</span> 09</div>
      </section>

      {error && (
        <div className="data-error" role="alert">
          <AlertTriangle size={17} />
          <span>{error}</span>
          <button type="button" onClick={fetchData}>Retry</button>
        </div>
      )}

      <section className="metrics-grid" aria-label="Security metrics">
        <MetricCard
          label="Risk score"
          value={loading ? '—' : riskScore}
          note="Highest stored AI finding"
          icon={Activity}
          tone="lime"
        />
        <MetricCard
          label="Active threats"
          value={loading ? '—' : activeAlerts}
          note="New or under investigation"
          icon={AlertTriangle}
          tone="coral"
        />
        <MetricCard
          label="Monitored endpoints"
          value={loading ? '—' : Number(monitoredEndpoints).toLocaleString()}
          note={`${summary.online} online · ${summary.offline} offline`}
          icon={Server}
          tone="mint"
        />
        <MetricCard
          label="System status"
          value={status}
          note="Backend health status"
          icon={Wifi}
          tone="neutral"
        />
      </section>

      <section className="charts-grid" aria-label="Security activity charts">
        <ChartPanel title="Endpoint resource utilization" subtitle="Latest reported CPU, memory, and disk usage by device">
          <div className="chart-key">
            <span><i className="key-green" /> CPU</span>
            <span><i className="key-white" /> Memory</span>
            <span><i className="key-coral" /> Disk</span>
          </div>
          <div className="chart-container">
            {deviceMetrics.length && chartsReady ? (
              <ResponsiveContainer width="100%" height="100%" minWidth={0} minHeight={180} initialDimension={{ width: 640, height: 226 }}>
                <BarChart data={deviceMetrics} margin={{ top: 8, right: 4, left: -20, bottom: 0 }}>
                  <CartesianGrid stroke="rgba(255,255,255,.07)" vertical={false} />
                  <XAxis dataKey="name" tickLine={false} axisLine={false} tick={{ fill: '#7c887c', fontSize: 10 }} />
                  <YAxis domain={[0, 100]} tickLine={false} axisLine={false} tick={{ fill: '#7c887c', fontSize: 10 }} />
                  <Tooltip {...chartTooltip} />
                  <Bar dataKey="cpu" name="CPU %" fill="#b7ff82" radius={[4, 4, 0, 0]} />
                  <Bar dataKey="memory" name="Memory %" fill="#eff4eb" radius={[4, 4, 0, 0]} />
                  <Bar dataKey="disk" name="Disk %" fill="#ff8d72" radius={[4, 4, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            ) : <div className="chart-empty">{loading || (deviceMetrics.length && !chartsReady) ? 'Loading endpoint telemetry…' : 'No endpoint telemetry has been reported.'}</div>}
          </div>
        </ChartPanel>

        <ChartPanel title="Device connectivity" subtitle="Heartbeat status from registered endpoint agents">
          <div className="chart-key">
            <span><i className="key-green" /> Devices</span>
          </div>
          <div className="chart-container">
            {!loading && chartsReady ? (
              <ResponsiveContainer width="100%" height="100%" minWidth={0} minHeight={180} initialDimension={{ width: 640, height: 226 }}>
                <BarChart data={connectivityData} margin={{ top: 8, right: 0, left: -20, bottom: 0 }} barGap={3}>
                  <CartesianGrid stroke="rgba(255,255,255,.07)" vertical={false} />
                  <XAxis dataKey="state" tickLine={false} axisLine={false} tick={{ fill: '#7c887c', fontSize: 10 }} />
                  <YAxis tickLine={false} axisLine={false} tick={{ fill: '#7c887c', fontSize: 10 }} />
                  <Tooltip {...chartTooltip} cursor={{ fill: 'rgba(255,255,255,.04)' }} />
                  <Bar dataKey="devices" name="Devices" fill="#b7ff82" radius={[4, 4, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            ) : <div className="chart-empty">{loading ? 'Loading device status…' : 'Device status unavailable.'}</div>}
          </div>
        </ChartPanel>
      </section>

      <section className="lower-grid">
        <ChartPanel title="Detected risk scores" subtitle="Stored evidence-backed endpoint findings" className="risk-panel">
          <div className="chart-key"><span><i className="key-green" /> Risk score</span></div>
          <div className="chart-container chart-container-short">
            {riskTrendData.length && chartsReady ? (
              <ResponsiveContainer width="100%" height="100%" minWidth={0} minHeight={160} initialDimension={{ width: 640, height: 180 }}>
                <LineChart data={riskTrendData} margin={{ top: 8, right: 8, left: -20, bottom: 0 }}>
                  <CartesianGrid stroke="rgba(255,255,255,.07)" vertical={false} />
                  <XAxis dataKey="day" tickLine={false} axisLine={false} tick={{ fill: '#7c887c', fontSize: 10 }} />
                  <YAxis domain={[0, 100]} tickLine={false} axisLine={false} tick={{ fill: '#7c887c', fontSize: 10 }} />
                  <Tooltip {...chartTooltip} />
                  <Line type="monotone" dataKey="score" name="Risk" stroke="#b7ff82" strokeWidth={2} dot={false} activeDot={{ r: 4, fill: '#b7ff82', stroke: '#111' }} />
                </LineChart>
              </ResponsiveContainer>
            ) : <div className="chart-empty">{loading || (riskTrendData.length && !chartsReady) ? 'Loading risk findings…' : 'No risk findings are available.'}</div>}
          </div>
        </ChartPanel>

        <section className="dashboard-panel threats-panel">
          <div className="panel-heading">
            <div>
              <h2>Threat activity</h2>
              <p>Recent signals across your environment</p>
            </div>
            <Link to="/app/threats" className="panel-arrow" aria-label="Open threat detection"><ArrowRight size={16} /></Link>
          </div>
          <label className="threat-search">
            <Search size={15} />
            <input
              type="search"
              placeholder="Search threats or IPs"
              value={search}
              onChange={(event) => setSearch(event.target.value)}
              aria-label="Search threats or IP addresses"
            />
          </label>
          <div className="threat-list">
            {filteredThreats.slice(0, 5).map((threat, index) => {
              const isActive = ['New', 'Open', 'Investigating', 'Contained', 'Under Investigation'].includes(threat.status);
              const isInvestigating = ['Investigating', 'Under Investigation'].includes(threat.status);
              return (
                <article className="threat-row" key={`${threat.name || threat.title}-${index}`}>
                  <span className={`threat-marker ${isActive ? 'marker-alert' : isInvestigating ? 'marker-watch' : 'marker-safe'}`}>
                    {isActive ? <AlertTriangle size={15} /> : <CircleCheck size={15} />}
                  </span>
                  <div className="threat-copy">
                    <strong>{threat.name || threat.title || 'Security event'}</strong>
                    <span>{threat.desc || threat.explanation || threat.ip || 'Detection event'}</span>
                  </div>
                  <span className={`threat-status ${isActive ? 'status-alert' : isInvestigating ? 'status-watch' : 'status-safe'}`}>
                    {threat.status || 'Detected'}
                  </span>
                </article>
              );
            })}
            {!filteredThreats.length && (
              <div className="threat-empty">{search ? 'No threats match your search.' : loading ? 'Loading threat activity…' : 'No active threats detected.'}</div>
            )}
          </div>
          <Link to="/app/threats" className="view-all-link">View all detections <ArrowRight size={14} /></Link>
        </section>
      </section>
    </div>
  );
}
