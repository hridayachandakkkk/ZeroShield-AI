import React from 'react';
import { NavLink, useNavigate } from 'react-router-dom';
import {
    Activity,
    Brain,
    FileText,
    Globe2,
    LayoutDashboard,
    LockKeyhole,
    LogOut,
    Radar,
    Settings,
    ShieldCheck,
    Target,
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';

const navigation = [
    {
        label: 'MONITOR',
        items: [
            { to: '/app/dashboard', icon: LayoutDashboard, label: 'Overview Dashboard', end: true },
            { to: '/app/endpoints', icon: Activity, label: 'Endpoint Monitoring' },
            { to: '/app/threats', icon: Radar, label: 'Threat Detection' },
            { to: '/app/ai-analysis', icon: Brain, label: 'AI Analysis' },
        ],
    },
    {
        label: 'PROTECT',
        items: [
            { to: '/app/simulation', icon: Target, label: 'Attack Simulation' },
            { to: '/app/response', icon: ShieldCheck, label: 'Response Engine' },
            { to: '/app/intel', icon: Globe2, label: 'Threat Intelligence' },
            { to: '/app/logs', icon: FileText, label: 'Security Logs' },
        ],
    },
];

export default function Sidebar({ isCollapsed, isMobileOpen, setIsMobileOpen }) {
    const navigate = useNavigate();
    const { user, logout } = useAuth();

    const handleLogout = () => {
        if (logout) logout();
        else {
            localStorage.removeItem('zeroshield_token');
            localStorage.removeItem('zeroshield_user');
        }
        navigate('/');
    };

    const sidebarWidth = isCollapsed ? 'md:w-[76px]' : 'md:w-[264px]';
    const mobileTransform = isMobileOpen ? 'translate-x-0' : '-translate-x-full';

    return (
        <aside className={`app-sidebar ${sidebarWidth} ${mobileTransform} md:translate-x-0`}>
            <button
                type="button"
                className={`brand-lockup ${isCollapsed ? 'brand-lockup-collapsed' : ''}`}
                onClick={() => navigate('/app/dashboard')}
                aria-label="ZeroShield AI overview"
            >
                <span className="brand-mark"><ShieldCheck size={18} strokeWidth={1.8} /></span>
                {!isCollapsed && (
                    <span className="brand-copy">
                        <span className="brand-name">ZeroShield <b>AI</b></span>
                        <span className="brand-caption">SECURITY OPERATIONS</span>
                    </span>
                )}
            </button>

            <nav className="sidebar-navigation" aria-label="Main navigation">
                {navigation.map((group) => (
                    <div className="nav-group" key={group.label}>
                        {!isCollapsed && <p className="nav-group-label">{group.label}</p>}
                        {group.items.map(({ to, icon: Icon, label, end }) => (
                            <NavLink
                                key={to}
                                to={to}
                                end={end}
                                title={isCollapsed ? label : undefined}
                                onClick={() => setIsMobileOpen?.(false)}
                                className={({ isActive }) => `sidebar-link${isActive ? ' sidebar-link-active' : ''}${isCollapsed ? ' sidebar-link-collapsed' : ''}`}
                            >
                                {React.createElement(Icon, { size: 18, strokeWidth: 1.7 })}
                                {!isCollapsed && <span>{label}</span>}
                                {isCollapsed && <span className="sidebar-tooltip">{label}</span>}
                            </NavLink>
                        ))}
                    </div>
                ))}
                <div className="nav-group nav-group-settings">
                    {!isCollapsed && <p className="nav-group-label">PREFERENCES</p>}
                    <NavLink
                        to="/app/settings"
                        title={isCollapsed ? 'Settings' : undefined}
                        onClick={() => setIsMobileOpen?.(false)}
                        className={({ isActive }) => `sidebar-link${isActive ? ' sidebar-link-active' : ''}${isCollapsed ? ' sidebar-link-collapsed' : ''}`}
                    >
                        <Settings size={18} strokeWidth={1.7} />
                        {!isCollapsed && <span>Settings</span>}
                        {isCollapsed && <span className="sidebar-tooltip">Settings</span>}
                    </NavLink>
                </div>
            </nav>

            <div className={`sidebar-account ${isCollapsed ? 'sidebar-account-collapsed' : ''}`}>
                <span className="account-avatar"><LockKeyhole size={15} /></span>
                {!isCollapsed && (
                    <span className="account-details">
                        <span>{user?.name || (user?.email ? user.email.split('@')[0] : 'Security admin')}</span>
                        <small>{user?.role || 'Workspace member'}</small>
                    </span>
                )}
                <button className="logout-button" onClick={handleLogout} title="Sign out" aria-label="Sign out">
                    <LogOut size={16} />
                </button>
            </div>
        </aside>
    );
}
