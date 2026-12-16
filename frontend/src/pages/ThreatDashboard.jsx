import { createElement, useCallback, useEffect, useState } from 'react';
import {
  AlertTriangle,
  ArrowUpRight,
  Clock3,
  Globe2,
  LoaderCircle,
  Newspaper,
  RefreshCw,
  ShieldAlert
} from 'lucide-react';
import { api } from '../services/api';

const EMPTY_STATUS = [
  'CISA KEV',
  'NVD',
  'The Hacker News',
  'BleepingComputer'
].map((source) => ({
  source,
  status: 'pending',
  lastSuccessAt: null,
  recordCount: 0,
  error: null
}));

function formatTime(value) {
  if (!value) return 'Not yet collected';
  const date = new Date(value);
  return Number.isNaN(date.getTime())
    ? 'Not yet collected'
    : date.toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' });
}

function formatPublished(value) {
  if (!value) return 'Publication time unavailable';
  const date = new Date(value);
  return Number.isNaN(date.getTime())
    ? 'Publication time unavailable'
    : date.toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' });
}

function SummaryCard({ label, value, detail, icon: Icon, tone }) {
  return (
    <article className={`ti-stat ti-stat-${tone}`}>
      <div className="ti-stat-heading"><span>{label}</span>{createElement(Icon, { size: 17 })}</div>
      <strong>{value}</strong>
      <small>{detail}</small>
    </article>
  );
}

function ThreatLink({ item, children }) {
  const label = `${children} — source: ${item.source}`;
  if (!item.url) {
    return <span className="ti-item-title" aria-label={label}>{children}</span>;
  }
  return (
    <a className="ti-item-title" href={item.url} target="_blank" rel="noopener noreferrer" aria-label={label}>
      {children}<ArrowUpRight size={14} aria-hidden="true" />
    </a>
  );
}

function SourceStatus({ source }) {
  const statusLabel = {
    available: 'Available',
    unavailable: 'Unavailable',
    checking: 'Checking',
    pending: 'Not checked'
  }[source.status] || 'Unknown';
  return (
    <article className="ti-source-item">
      <div className="ti-source-name-row">
        <span className={`ti-source-indicator ti-source-indicator-${source.status}`} aria-hidden="true" />
        <strong>{source.source}</strong>
      </div>
      <span className={`ti-source-state ti-source-state-${source.status}`}>{statusLabel}</span>
      <small>
        {source.lastSuccessAt
          ? `Last success: ${formatTime(source.lastSuccessAt)}`
          : source.status === 'checking'
            ? 'First collection in progress'
            : 'No successful collection yet'}
      </small>
      {source.error && <small className="ti-source-error">{source.error}</small>}
    </article>
  );
}

function isRansomwareTagged(item) {
  const tags = Array.isArray(item.tags) ? item.tags : String(item.tags || '').split(',');
  return tags.some((tag) => tag.trim().toLowerCase() === 'ransomware');
}

function recordList(response) {
  return Array.isArray(response?.items) ? response.items : [];
}

export default function ThreatDashboard() {
  const [stats, setStats] = useState(null);
  const [kev, setKev] = useState([]);
  const [vulnerabilities, setVulnerabilities] = useState([]);
  const [news, setNews] = useState([]);
  const [sources, setSources] = useState(EMPTY_STATUS);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState('');

  const refresh = useCallback(async ({ showLoading = false, triggerCollection = false } = {}) => {
    if (showLoading) setLoading(true);
    setRefreshing(true);
    setError('');
    let collectionError = '';
    try {
      if (triggerCollection) {
        try {
          await api.post('/threat-intelligence/refresh');
        } catch (requestError) {
          collectionError = requestError.message || 'A source refresh could not be started.';
        }
      }

      const [nextStats, nextKev, nextVulnerabilities, nextNews, nextStatus] = await Promise.all([
        api.get('/threat-intelligence/stats'),
        api.get('/threat-intelligence/kev?limit=30'),
        api.get('/threat-intelligence/vulnerabilities?limit=20'),
        api.get('/threat-intelligence/news?limit=20'),
        api.get('/threat-intelligence/status')
      ]);
      setStats(nextStats);
      setKev(recordList(nextKev));
      setVulnerabilities(recordList(nextVulnerabilities));
      setNews(recordList(nextNews));
      setSources(Array.isArray(nextStatus.sources) ? nextStatus.sources : EMPTY_STATUS);
      setError(collectionError);
    } catch (requestError) {
      setError(requestError.message || 'Global threat intelligence could not be loaded.');
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }, []);

  useEffect(() => {
    refresh({ showLoading: true });
    const timer = window.setInterval(() => refresh(), 5 * 60 * 1000);
    return () => window.clearInterval(timer);
  }, [refresh]);

  return (
    <main className="workspace-page ti-page">
      <header className="ti-header">
        <div>
          <p className="ti-eyebrow"><span /> GLOBAL / THREAT INTELLIGENCE</p>
          <div className="ti-title-row">
            <div>
              <h1>Global threat<br /><span>intelligence.</span></h1>
              <p className="ti-intro">
                Exploited vulnerabilities, security reporting, and threat indicators from public sources.
              </p>
            </div>
            <button
              type="button"
              className="ti-refresh"
              onClick={() => refresh({ triggerCollection: true })}
              disabled={refreshing}
              aria-label="Refresh threat intelligence sources"
            >
              <RefreshCw size={15} className={refreshing ? 'ti-spin' : ''} />
              Refresh sources
            </button>
          </div>
        </div>
        <div className="ti-updated"><Clock3 size={14} /> Last updated: {formatTime(stats?.last_updated)}</div>
      </header>

      {error && (
        <div className="ti-error" role="alert">
          <AlertTriangle size={17} />
          <span>{error}</span>
          <button type="button" onClick={() => refresh({ showLoading: true, triggerCollection: true })}>Retry</button>
        </div>
      )}

      <section className="ti-stats" aria-label="Threat intelligence summary">
        <SummaryCard
          label="Exploited vulnerabilities"
          value={loading ? '—' : (stats?.exploited_vulnerabilities_7d ?? 0)}
          detail="CISA KEV additions in the last 7 days"
          icon={ShieldAlert}
          tone="red"
        />
        <SummaryCard
          label="Ransomware-linked"
          value={loading ? '—' : (stats?.ransomware_linked ?? 0)}
          detail="CISA entries marked Known"
          icon={AlertTriangle}
          tone="amber"
        />
        <SummaryCard
          label="Vulnerability records"
          value={loading ? '—' : (stats?.vulnerability_count ?? 0)}
          detail="Stored CISA KEV and recent NVD records"
          icon={ShieldAlert}
          tone="lime"
        />
        <SummaryCard
          label="Security news today"
          value={loading ? '—' : (stats?.news_today ?? 0)}
          detail="Items published today (UTC)"
          icon={Newspaper}
          tone="lime"
        />
      </section>

      <section className="ti-source-panel" aria-label="Threat intelligence source status">
        <div className="ti-source-heading">
          <div>
            <h2>Source status</h2>
            <p>Unavailable sources are reported explicitly; records shown are cached from successful collections.</p>
          </div>
          {refreshing && <LoaderCircle size={16} className="ti-spin" aria-label="Refresh in progress" />}
        </div>
        <div className="ti-source-grid">
          {sources.map((source) => <SourceStatus key={source.source} source={source} />)}
        </div>
      </section>

      <div className="ti-content-grid">
        <section className="ti-panel" aria-labelledby="ti-kev-heading">
          <div className="ti-panel-heading">
            <div className="ti-panel-icon ti-icon-red"><ShieldAlert size={17} /></div>
            <div>
              <h2 id="ti-kev-heading">Top Exploited Vulnerabilities</h2>
              <p>Recent entries from the CISA Known Exploited Vulnerabilities catalog.</p>
            </div>
          </div>
          {loading && kev.length === 0 ? (
            <div className="ti-state"><LoaderCircle size={19} className="ti-spin" /> Loading CISA records…</div>
          ) : kev.length === 0 ? (
            <div className="ti-state"><Globe2 size={18} /> No CISA records are available yet.</div>
          ) : (
            <div className="ti-list">
              {kev.map((item) => (
                <article className="ti-threat-item" key={`${item.source}:${item.externalId}`}>
                  <div className="ti-item-topline">
                    <span className={`ti-severity ti-severity-${item.severity || 'unknown'}`}>{item.severity || 'unknown'}</span>
                    {isRansomwareTagged(item) && <span className="ti-ransomware-badge">Ransomware</span>}
                  </div>
                  <ThreatLink item={item}>{item.title}</ThreatLink>
                  <div className="ti-item-meta">
                    <span>Source: {item.source}</span>
                    <time dateTime={item.published || undefined}>{formatPublished(item.published)}</time>
                  </div>
                </article>
              ))}
            </div>
          )}
        </section>

        <section className="ti-panel" aria-labelledby="ti-news-heading">
          <div className="ti-panel-heading">
            <div className="ti-panel-icon ti-icon-lime"><Newspaper size={17} /></div>
            <div>
              <h2 id="ti-news-heading">Latest Security News</h2>
              <p>Recent articles from The Hacker News and BleepingComputer.</p>
            </div>
          </div>
          {loading && news.length === 0 ? (
            <div className="ti-state"><LoaderCircle size={19} className="ti-spin" /> Loading news…</div>
          ) : news.length === 0 ? (
            <div className="ti-state"><Globe2 size={18} /> No security news is available yet.</div>
          ) : (
            <div className="ti-list">
              {news.map((item) => (
                <article className="ti-news-item" key={`${item.source}:${item.externalId}`}>
                  <ThreatLink item={item}>{item.title}</ThreatLink>
                  <div className="ti-item-meta">
                    <span className="ti-source-name">{item.source}</span>
                    <time dateTime={item.published || undefined}>{formatPublished(item.published)}</time>
                  </div>
                </article>
              ))}
            </div>
          )}
        </section>
      </div>

      <section className="ti-panel ti-nvd-panel" aria-labelledby="ti-nvd-heading">
        <div className="ti-panel-heading">
          <div className="ti-panel-icon ti-icon-lime"><ShieldAlert size={17} /></div>
          <div>
            <h2 id="ti-nvd-heading">Recent NVD Vulnerabilities</h2>
            <p>Published CVE records from the last 30 days, including CVSS severity when provided by NVD.</p>
          </div>
        </div>
        {loading && vulnerabilities.length === 0 ? (
          <div className="ti-state"><LoaderCircle size={19} className="ti-spin" /> Loading NVD records…</div>
        ) : vulnerabilities.length === 0 ? (
          <div className="ti-state"><Globe2 size={18} /> No NVD vulnerability records are available yet.</div>
        ) : (
          <div className="ti-list ti-nvd-list">
            {vulnerabilities.map((item) => (
              <article className="ti-threat-item" key={`${item.source}:${item.externalId}`}>
                <div className="ti-item-topline">
                  <span className={`ti-severity ti-severity-${item.severity || 'unknown'}`}>{item.severity || 'unknown'}</span>
                  {item.cvssScore !== null && item.cvssScore !== undefined && (
                    <span className="ti-cvss">CVSS {item.cvssScore}</span>
                  )}
                  {item.isKev && <span className="ti-ransomware-badge">CISA KEV</span>}
                </div>
                <ThreatLink item={item}>{item.title}</ThreatLink>
                <div className="ti-item-meta">
                  <span>Source: {item.source}</span>
                  <time dateTime={item.published || undefined}>{formatPublished(item.published)}</time>
                </div>
              </article>
            ))}
          </div>
        )}
      </section>

      <footer className="ti-footer">
        <span><Globe2 size={14} /> Sources: CISA KEV, NVD, The Hacker News, and BleepingComputer.</span>
        <span>Scheduled collection every 30 minutes; dashboard checks cached data every 5 minutes.</span>
      </footer>
    </main>
  );
}
