import React, { useCallback, useEffect, useRef, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
    Activity,
    AlertTriangle,
    ArrowRight,
    ArrowUpRight,
    Brain,
    Check,
    ChevronRight,
    CircuitBoard,
    Lock,
    Network,
    Radio,
    Server,
    Shield,
    Zap,
} from 'lucide-react';
import { api } from '../services/api';
import { connectAuthenticatedSocket } from '../services/socket';

const GRID_COLUMNS = 16;
const GRID_ROWS = 10;
const GRID_CELLS = Array.from({ length: GRID_COLUMNS * GRID_ROWS }, (_, index) => index);
const GRID_SIGNALS = [
    { label: 'SHIELD', icon: Shield },
    { label: 'FIREWALL', icon: Lock },
    { label: 'ENCRYPTION', icon: Lock },
    { label: 'AI DEFENSE', icon: Brain },
    { label: 'THREAT DETECTED', icon: AlertTriangle },
    { label: 'SECURE CONNECTION', icon: Network },
    { label: 'CIRCUIT SYNC', icon: CircuitBoard },
    { label: 'NODE / LINK', icon: Radio },
];

const LandingGridCell = React.memo(function LandingGridCell({ index, activeCell }) {
    const signal = GRID_SIGNALS[index % GRID_SIGNALS.length];
    const SignalIcon = signal.icon;
    const trailStyle = activeCell
        ? {
            '--trail-delay': `${Math.round(activeCell.distance * 65)}ms`,
            '--trail-strength': Math.max(0.35, 1 - activeCell.distance * 0.24),
        }
        : undefined;

    return (
        <div
            className={`landing-grid-cell${activeCell ? ' landing-grid-cell-active' : ''}`}
            style={trailStyle}
        >
            <span className={`landing-grid-signal${activeCell ? ' landing-grid-signal-visible' : ''}`}>
                {index % 3 === 0 ? (
                    <>
                        <SignalIcon size={9} strokeWidth={1.8} />
                        <span>{signal.label}</span>
                    </>
                ) : index % 3 === 1 ? (
                    <span className="landing-grid-binary">0101 1010</span>
                ) : (
                    <span className="landing-grid-circuit" />
                )}
            </span>
        </div>
    );
}, (previous, next) => previous.activeCell?.distance === next.activeCell?.distance);

const FEATURES = [
    {
        eyebrow: '01 / DETECT',
        title: 'Behavioral detection',
        description: 'Recognize abnormal activity in context, not just against a list of known signatures.',
        icon: Activity,
    },
    {
        eyebrow: '02 / CONTAIN',
        title: 'Real-time isolation',
        description: 'Automatically contain suspicious activity before it can move across your network.',
        icon: Shield,
    },
    {
        eyebrow: '03 / UNDERSTAND',
        title: 'AI threat analysis',
        description: 'Turn noisy signals into clear, actionable intelligence for your security team.',
        icon: Brain,
    },
    {
        eyebrow: '04 / PROTECT',
        title: 'Threat intelligence',
        description: 'Connect your security posture to a continually evolving view of emerging risks.',
        icon: Network,
    },
    {
        eyebrow: '05 / VALIDATE',
        title: 'Attack simulation',
        description: 'Safely test your defenses and discover weak points before attackers do.',
        icon: Zap,
    },
    {
        eyebrow: '06 / RESPOND',
        title: 'Response automation',
        description: 'Move from detection to a consistent response with less manual effort.',
        icon: Server,
    },
];

const LandingGridTrail = React.memo(function LandingGridTrail() {
    const gridRef = useRef(null);
    const frameRef = useRef(0);
    const pointerRef = useRef(null);
    const [activeCells, setActiveCells] = useState([]);
    const [cursor, setCursor] = useState(null);

    useEffect(() => {
        const hoverQuery = window.matchMedia('(hover: hover) and (pointer: fine)');
        const reducedMotionQuery = window.matchMedia('(prefers-reduced-motion: reduce)');

        const clearTrail = () => {
            pointerRef.current = null;
            if (frameRef.current) {
                window.cancelAnimationFrame(frameRef.current);
                frameRef.current = 0;
            }
            setActiveCells((current) => current.length ? [] : current);
            setCursor((current) => current ? null : current);
        };

        const handlePointerMove = (event) => {
            const target = event.target;
            const overControl = target instanceof Element
                && target.closest('a, button, input, textarea, select, [role="button"]');

            if (
                event.pointerType === 'touch'
                || !hoverQuery.matches
                || reducedMotionQuery.matches
                || overControl
            ) {
                clearTrail();
                return;
            }

            pointerRef.current = { x: event.clientX, y: event.clientY };
            if (frameRef.current) return;

            frameRef.current = window.requestAnimationFrame(() => {
                frameRef.current = 0;
                const pointer = pointerRef.current;
                const bounds = gridRef.current?.getBoundingClientRect();
                if (!pointer || !bounds?.width || !bounds.height) {
                    clearTrail();
                    return;
                }

                const x = pointer.x - bounds.left;
                const y = pointer.y - bounds.top;
                const cellWidth = bounds.width / GRID_COLUMNS;
                const cellHeight = bounds.height / GRID_ROWS;
                const column = Math.min(GRID_COLUMNS - 1, Math.max(0, Math.floor(x / cellWidth)));
                const row = Math.min(GRID_ROWS - 1, Math.max(0, Math.floor(y / cellHeight)));
                const nearby = [];

                for (let rowOffset = -2; rowOffset <= 2; rowOffset += 1) {
                    for (let columnOffset = -2; columnOffset <= 2; columnOffset += 1) {
                        const distance = Math.hypot(columnOffset, rowOffset);
                        const nextRow = row + rowOffset;
                        const nextColumn = column + columnOffset;
                        if (
                            distance > 2.2
                            || nextRow < 0
                            || nextRow >= GRID_ROWS
                            || nextColumn < 0
                            || nextColumn >= GRID_COLUMNS
                        ) continue;

                        nearby.push({
                            index: nextRow * GRID_COLUMNS + nextColumn,
                            distance,
                        });
                    }
                }

                setCursor({ x, y });
                setActiveCells(nearby);
            });
        };

        const handlePointerOut = (event) => {
            if (!event.relatedTarget) clearTrail();
        };
        const handlePreferenceChange = () => {
            if (!hoverQuery.matches || reducedMotionQuery.matches) clearTrail();
        };

        window.addEventListener('pointermove', handlePointerMove, { passive: true });
        window.addEventListener('pointerout', handlePointerOut);
        window.addEventListener('blur', clearTrail);
        hoverQuery.addEventListener('change', handlePreferenceChange);
        reducedMotionQuery.addEventListener('change', handlePreferenceChange);
        return () => {
            window.removeEventListener('pointermove', handlePointerMove);
            window.removeEventListener('pointerout', handlePointerOut);
            window.removeEventListener('blur', clearTrail);
            hoverQuery.removeEventListener('change', handlePreferenceChange);
            reducedMotionQuery.removeEventListener('change', handlePreferenceChange);
            if (frameRef.current) window.cancelAnimationFrame(frameRef.current);
        };
    }, []);

    const activeCellMap = new Map(activeCells.map((cell) => [cell.index, cell]));

    return (
        <div ref={gridRef} className="landing-grid-backdrop" aria-hidden="true">
            <div className="landing-grid-cells">
                {GRID_CELLS.map((index) => {
                    const activeCell = activeCellMap.get(index);
                    return <LandingGridCell key={index} index={index} activeCell={activeCell} />;
                })}
            </div>
            <div
                className={`landing-grid-cursor-glow${cursor ? ' landing-grid-cursor-visible' : ''}`}
                style={cursor ? { left: cursor.x, top: cursor.y } : undefined}
            />
        </div>
    );
});

function AnimatedNumber({ value }) {
    const [displayValue, setDisplayValue] = useState(null);
    const displayRef = useRef(null);

    useEffect(() => {
        const target = Number(value);
        if (value === null || value === undefined || !Number.isFinite(target)) {
            displayRef.current = null;
            return undefined;
        }

        const from = displayRef.current ?? 0;
        const reducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
        if (reducedMotion) {
            const frame = window.requestAnimationFrame(() => {
                displayRef.current = target;
                setDisplayValue(target);
            });
            return () => window.cancelAnimationFrame(frame);
        }

        if (from === target) {
            displayRef.current = target;
            return undefined;
        }

        const startedAt = performance.now();
        let frame = 0;
        const animate = (now) => {
            const progress = Math.min(1, (now - startedAt) / 900);
            const eased = 1 - ((1 - progress) ** 3);
            const nextValue = Math.round(from + ((target - from) * eased));
            displayRef.current = nextValue;
            setDisplayValue(nextValue);
            if (progress < 1) frame = window.requestAnimationFrame(animate);
        };

        frame = window.requestAnimationFrame(animate);
        return () => window.cancelAnimationFrame(frame);
    }, [value]);

    if (value === null || value === undefined || !Number.isFinite(Number(value))) return <span>—</span>;
    return <span>{(displayValue ?? 0).toLocaleString()}</span>;
}

function Reveal({ delay = 0, className = '', role, children }) {
    const ref = useRef(null);
    const [visible, setVisible] = useState(false);

    useEffect(() => {
        const node = ref.current;
        if (!node) return undefined;
        if (
            window.matchMedia('(prefers-reduced-motion: reduce)').matches
            || !('IntersectionObserver' in window)
        ) {
            const frame = window.requestAnimationFrame(() => setVisible(true));
            return () => window.cancelAnimationFrame(frame);
        }

        const observer = new IntersectionObserver(([entry]) => {
            if (entry.isIntersecting) {
                setVisible(true);
                observer.unobserve(node);
            }
        }, { threshold: 0.14, rootMargin: '0px 0px -5% 0px' });
        observer.observe(node);
        return () => observer.disconnect();
    }, []);

    return (
        <div
            ref={ref}
            role={role}
            className={`landing-reveal${visible ? ' landing-reveal-visible' : ''}${className ? ` ${className}` : ''}`}
            style={{ '--reveal-delay': `${delay}ms` }}
        >
            {children}
        </div>
    );
}

export default function LandingPage() {
    const navigate = useNavigate();
    const [scrolled, setScrolled] = useState(false);
    const [stats, setStats] = useState(null);
    const [liveStats, setLiveStats] = useState(null);
    const [loadingStats, setLoadingStats] = useState(true);
    const [statsError, setStatsError] = useState('');
    const [liveConnection, setLiveConnection] = useState('connecting');
    const [selectedTrafficIndex, setSelectedTrafficIndex] = useState(null);

    const fetchStats = useCallback(async () => {
        setLoadingStats(true);
        setStatsError('');
        try {
            const result = await api.get('/stats');
            setStats(result);
        } catch (error) {
            console.error('Failed to load public landing metrics:', error);
            setStatsError(error.message || 'Live metrics could not be loaded.');
        } finally {
            setLoadingStats(false);
        }
    }, []);

    useEffect(() => {
        const previousTitle = document.title;
        document.title = 'ZeroShield AI | AI-Powered Cyber Defense';
        return () => {
            document.title = previousTitle;
        };
    }, []);

    useEffect(() => {
        const handleScroll = () => {
            setScrolled((current) => {
                const next = window.scrollY > 24;
                return current === next ? current : next;
            });
        };
        window.addEventListener('scroll', handleScroll, { passive: true });
        return () => window.removeEventListener('scroll', handleScroll);
    }, []);

    useEffect(() => {
        fetchStats();
        const socket = connectAuthenticatedSocket();
        socket.on('connect', () => setLiveConnection('connected'));
        socket.on('disconnect', () => setLiveConnection('offline'));
        socket.on('connect_error', () => setLiveConnection('offline'));
        socket.on('stats_update', (data) => {
            setLiveStats(data);
            setLiveConnection('connected');
        });
        return () => {
            socket.disconnect();
        };
    }, [fetchStats]);

    const trafficData = Array.isArray(stats?.traffic_data) ? stats.traffic_data : [];
    const trafficMaximum = Math.max(1, ...trafficData.map((point) => Number(point.value) || 0));
    const activeTrafficIndex = selectedTrafficIndex ?? trafficData.length - 1;
    const selectedPoint = trafficData[activeTrafficIndex];
    const preventedCount = liveStats?.totalThreatsPrevented ?? stats?.threats_prevented ?? null;
    const criticalAlerts = stats?.critical_alerts ?? stats?.active_alerts ?? liveStats?.totalThreatsDetected ?? null;
    const backendStatus = String(stats?.system_status || '').toLowerCase();
    const secure = ['online', 'active', 'healthy', 'secure'].includes(backendStatus);

    return (
        <main className="landing-page">
            <LandingGridTrail />
            <div className="landing-ambient landing-ambient-one" aria-hidden="true" />
            <div className="landing-ambient landing-ambient-two" aria-hidden="true" />

            <nav className={`landing-nav${scrolled ? ' landing-nav-scrolled' : ''}`} aria-label="Main navigation">
                <a className="landing-brand" href="#top" aria-label="ZeroShield AI home">
                    <span className="landing-brand-mark"><Shield size={22} strokeWidth={1.8} /></span>
                    <span>ZEROSHIELD<span className="landing-brand-suffix">.AI</span></span>
                </a>
                <div className="landing-nav-links">
                    <a href="#features">Features</a>
                    <a href="#defense">AI Defense</a>
                    <button className="landing-nav-signin" type="button" onClick={() => navigate('/auth')}>
                        Sign In <ArrowUpRight size={14} />
                    </button>
                </div>
            </nav>

            <section className="landing-hero" id="top">
                <div className="landing-hero-inner">
                    <div className="landing-hero-copy">
                        <div className="landing-engine-badge">
                            <span className="landing-live-dot" />
                            <span>NEURAL THREAT ENGINE <b>v3.0</b> ACTIVE</span>
                        </div>
                        <h1 className="landing-hero-title">
                            <span className="landing-title-line">PROACTIVE</span>
                            <span className="landing-title-line landing-title-accent">AI DEFENSE</span>
                        </h1>
                        <p className="landing-hero-description">
                            Advanced behavioral analysis and real-time threat detection powered by next-generation neural networks. Protect your infrastructure before zero-day vulnerabilities are exploited.
                        </p>
                        <div className="landing-hero-actions">
                            <button className="landing-button landing-button-primary" type="button" onClick={() => navigate('/auth')}>
                                GET STARTED <ChevronRight size={17} />
                            </button>
                            <button className="landing-button landing-button-secondary" type="button" onClick={() => navigate('/auth')}>
                                VIEW DASHBOARD <ArrowUpRight size={15} />
                            </button>
                        </div>
                        <div className="landing-hero-proof">
                            <span><Check size={14} /> Continuous monitoring</span>
                            <span><Check size={14} /> Intelligent response</span>
                        </div>
                    </div>

                    <div className="landing-dashboard-wrap">
                        <div className="landing-dashboard-orbit landing-dashboard-orbit-one" aria-hidden="true" />
                        <div className="landing-dashboard-orbit landing-dashboard-orbit-two" aria-hidden="true" />
                        <section className="landing-dashboard" aria-label="Live security metrics">
                            <header className="landing-dashboard-header">
                                <div className="landing-window-controls" aria-hidden="true">
                                    <span /><span /><span />
                                </div>
                                <div className="landing-dash-title">
                                    <span>ZEROSHIELD / SENTINEL</span>
                                    <small>CONTROL PLANE</small>
                                </div>
                                <div className={`landing-connection-state${liveConnection === 'connected' ? ' is-connected' : ''}`}>
                                    <i /> {liveConnection === 'connected' ? 'LIVE' : liveConnection === 'connecting' ? 'SYNC' : 'OFFLINE'}
                                </div>
                            </header>

                            <div className="landing-dashboard-body">
                                <div className="landing-traffic-card">
                                    <div className="landing-card-heading">
                                        <div>
                                            <span className="landing-micro-label">NETWORK TELEMETRY</span>
                                            <h2>LIVE TRAFFIC ANALYSIS</h2>
                                        </div>
                                        <span className="landing-chart-range">24H <Activity size={13} /></span>
                                    </div>
                                    {trafficData.length ? (
                                        <>
                                            <div className="landing-chart">
                                                <div className="landing-chart-guides" aria-hidden="true"><i /><i /><i /><i /></div>
                                                <div className="landing-chart-bars" role="group" aria-label="Backend traffic data">
                                                    {trafficData.slice(-16).map((point, index, visibleData) => {
                                                        const value = Number(point.value) || 0;
                                                        const anomalies = Number(point.anomalies) || 0;
                                                        const sourceIndex = trafficData.length - visibleData.length + index;
                                                        const isSelected = activeTrafficIndex === sourceIndex;
                                                        return (
                                                            <button
                                                                className={`landing-chart-bar${isSelected ? ' is-selected' : ''}`}
                                                                key={`${point.time || 'traffic'}-${sourceIndex}`}
                                                                type="button"
                                                                style={{
                                                                    '--bar-height': `${Math.max(4, (value / trafficMaximum) * 100)}%`,
                                                                    '--bar-index': index,
                                                                }}
                                                                title={`${point.time || 'Traffic'} · ${value.toLocaleString()} requests · ${anomalies.toLocaleString()} anomalies`}
                                                                aria-label={`${point.time || 'Traffic'}: ${value.toLocaleString()} requests, ${anomalies.toLocaleString()} anomalies`}
                                                                aria-pressed={isSelected}
                                                                onClick={() => setSelectedTrafficIndex(sourceIndex)}
                                                            >
                                                                <span className="landing-chart-anomaly" style={{ height: `${Math.min(100, (anomalies / trafficMaximum) * 100)}%` }} />
                                                            </button>
                                                        );
                                                    })}
                                                </div>
                                            </div>
                                            <div className="landing-chart-footer">
                                                <span>{selectedPoint?.time || 'LIVE WINDOW'}</span>
                                                <span className="landing-chart-legend"><i /> Requests <i className="landing-legend-anomaly" /> Anomalies</span>
                                                <strong>{selectedPoint ? Number(selectedPoint.value || 0).toLocaleString() : '—'} <small>REQ</small></strong>
                                            </div>
                                        </>
                                    ) : (
                                        <div className="landing-chart-empty">
                                            {loadingStats ? 'SYNCING BACKEND TELEMETRY…' : 'TRAFFIC DATA UNAVAILABLE'}
                                        </div>
                                    )}
                                </div>

                                <div className="landing-dashboard-metrics">
                                    <article className="landing-live-metric landing-live-metric-shield">
                                        <div className="landing-metric-icon"><Shield size={16} /></div>
                                        <span className="landing-micro-label">THREATS PREVENTED</span>
                                        <strong><AnimatedNumber value={preventedCount} /></strong>
                                        <small>Automated containment</small>
                                    </article>
                                    <article className="landing-live-metric landing-live-metric-alert">
                                        <div className="landing-metric-icon"><AlertTriangle size={16} /></div>
                                        <span className="landing-micro-label">CRITICAL ALERTS</span>
                                        <strong><AnimatedNumber value={criticalAlerts} /></strong>
                                        <small>Active detections</small>
                                    </article>
                                </div>

                                <div className="landing-dashboard-status">
                                    <div className="landing-status-emblem"><Shield size={18} /></div>
                                    <div>
                                        <span className="landing-micro-label">SYSTEM STATUS</span>
                                        <strong className={secure ? 'is-secure' : ''}><i /> {secure ? 'SECURE' : loadingStats ? 'SYNCING' : 'UNAVAILABLE'}</strong>
                                    </div>
                                    <div className="landing-status-detail">
                                        <span>{stats?.monitored_endpoints == null ? 'ENDPOINTS' : `${Number(stats.monitored_endpoints).toLocaleString()} ENDPOINTS`}</span>
                                        <b>{stats?.monitored_endpoints == null ? '—' : 'MONITORED'}</b>
                                    </div>
                                </div>

                                {statsError && (
                                    <div className="landing-data-error" role="alert">
                                        <span>{statsError}</span>
                                        <button type="button" onClick={fetchStats}>RETRY <ArrowRight size={12} /></button>
                                    </div>
                                )}
                            </div>
                            <div className="landing-dashboard-edge" aria-hidden="true" />
                        </section>
                        <div className="landing-float-chip">
                            <span className="landing-float-chip-icon"><Radio size={16} /></span>
                            <span><b>AI DEFENSE ACTIVE</b><small>MONITORING NETWORK EDGE</small></span>
                            <i />
                        </div>
                        <div className="landing-index-mark" aria-hidden="true">01 <span>/</span> 09</div>
                    </div>
                </div>
                <a className="landing-scroll-cue" href="#overview"><span /> SCROLL TO EXPLORE</a>
            </section>

            <section className="landing-proof-section" id="overview">
                <Reveal className="landing-section-heading">
                    <span className="landing-section-eyebrow"><span /> THE ZERO-DAY PROBLEM</span>
                    <h2>Unknown threats demand <em>intelligent defense.</em></h2>
                    <p>Traditional signature-based security can miss the threats it has never seen. ZeroShield AI looks for behavior that breaks the pattern.</p>
                </Reveal>
                <div className="landing-proof-grid">
                    {[
                        { stat: '73%', label: 'of organizations are hit by zero-day exploits annually', icon: AlertTriangle },
                        { stat: '$4.5M', label: 'average cost of a single zero-day data breach', icon: Activity },
                        { stat: '< 24h', label: 'detection window before lateral damage can spread', icon: Radio },
                    ].map((item, index) => {
                        const Icon = item.icon;
                        return (
                            <Reveal role="article" className="landing-proof-card" delay={index * 100} key={item.stat}>
                                <span className="landing-proof-icon"><Icon size={17} /></span>
                                <strong>{item.stat}</strong>
                                <p>{item.label}</p>
                                <span className="landing-proof-index">0{index + 1}</span>
                            </Reveal>
                        );
                    })}
                </div>
            </section>

            <section className="landing-defense-section" id="defense">
                <div className="landing-defense-inner">
                    <Reveal className="landing-defense-copy">
                        <span className="landing-section-eyebrow"><span /> ENGINE CAPABILITIES</span>
                        <h2>Behavioral <em>detection core.</em></h2>
                        <p>Our proprietary neural networks do not wait for threat signatures. By understanding baseline operational parameters, ZeroShield AI flags and isolates anomalous behavior before it becomes a breach.</p>
                        <div className="landing-capability-list">
                            <div>
                                <span><Zap size={17} /></span>
                                <div><h3>Real-time isolation</h3><p>Micro-segmentation contains suspicious activity and limits lateral movement.</p></div>
                            </div>
                            <div>
                                <span><Server size={17} /></span>
                                <div><h3>Infrastructure agnostic</h3><p>Bring consistent visibility to cloud, hybrid, and on-premise environments.</p></div>
                            </div>
                        </div>
                    </Reveal>

                    <Reveal className="landing-network-panel" delay={120}>
                        <div className="landing-network-heading"><span>NEURAL ACTIVITY MAP</span><span><i /> ENCRYPTED</span></div>
                        <div className="landing-network-visual" aria-label="Illustration of connected protected network nodes" role="img">
                            <svg className="landing-network-lines" viewBox="0 0 540 360" aria-hidden="true">
                                <path d="M92 93 214 169 400 74M214 169l-91 113m91-113 212 113M400 74l35 208M123 282l312 0" />
                                <path d="M92 93 400 74M92 93l343 189M214 169l221 113" className="landing-network-line-bright" />
                            </svg>
                            <div className="landing-network-node landing-node-core"><Shield size={27} /><span>ZERO CORE</span></div>
                            <div className="landing-network-node landing-node-one"><Lock size={16} /><span>IDENTITY</span></div>
                            <div className="landing-network-node landing-node-two"><Network size={16} /><span>NETWORK</span></div>
                            <div className="landing-network-node landing-node-three"><Server size={16} /><span>ENDPOINT</span></div>
                            <div className="landing-network-node landing-node-four"><Brain size={16} /><span>AI ENGINE</span></div>
                            <div className="landing-network-scan" aria-hidden="true" />
                        </div>
                        <div className="landing-network-footer"><span>THREAT SURFACE</span><strong>CONTINUOUSLY OBSERVED</strong><span>0.04ms</span></div>
                    </Reveal>
                </div>
            </section>

            <section className="landing-features-section" id="features">
                <Reveal className="landing-section-heading">
                    <span className="landing-section-eyebrow"><span /> BUILT FOR THE UNKNOWN</span>
                    <h2>One platform. <em>Every layer.</em></h2>
                    <p>A connected toolkit for teams who need to see more, understand faster, and respond with confidence.</p>
                </Reveal>
                <div className="landing-features-grid">
                    {FEATURES.map((feature, index) => {
                        const Icon = feature.icon;
                        return (
                            <Reveal role="article" className="landing-feature-card" delay={(index % 3) * 85} key={feature.title}>
                                <div className="landing-feature-top"><span>{feature.eyebrow}</span><ArrowUpRight size={15} /></div>
                                <span className="landing-feature-icon"><Icon size={19} /></span>
                                <h3>{feature.title}</h3>
                                <p>{feature.description}</p>
                                <span className="landing-feature-rule" />
                            </Reveal>
                        );
                    })}
                </div>
            </section>

            <section className="landing-cta-section">
                <div className="landing-cta-orbit" aria-hidden="true" />
                <Reveal className="landing-cta-content">
                    <span className="landing-section-eyebrow"><span /> YOUR NEXT MOVE</span>
                    <h2>Make the first move.<br /><em>Stay ahead of the threat.</em></h2>
                    <p>See how ZeroShield AI helps your team build a more proactive defense.</p>
                    <button className="landing-button landing-button-primary landing-cta-button" type="button" onClick={() => navigate('/auth')}>
                        START PROTECTING YOUR INFRASTRUCTURE <ChevronRight size={17} />
                    </button>
                    <div className="landing-cta-assurances"><span><Shield size={14} /> PROACTIVE DEFENSE</span><span><Lock size={14} /> SECURE BY DESIGN</span></div>
                </Reveal>
            </section>

            <footer className="landing-footer">
                <a className="landing-brand landing-footer-brand" href="#top">
                    <span className="landing-brand-mark"><Shield size={19} /></span>
                    <span>ZEROSHIELD<span className="landing-brand-suffix">.AI</span></span>
                </a>
                <span className="landing-copyright">© 2026 ZeroShield Security Systems. All rights reserved.</span>
                <div className="landing-footer-links">
                    <a href="#">Privacy</a><a href="#">Terms</a><a href="#">API</a>
                </div>
            </footer>
        </main>
    );
}
