import React, { useState, useEffect } from 'react';
import { Outlet, useLocation } from 'react-router-dom';
import { PanelLeft, Menu, Bell, Wifi, WifiOff } from 'lucide-react';
import Sidebar from './Sidebar';
import NotificationDropdown from './NotificationDropdown';
import { api } from '../services/api';

const HealthStatus = () => {
    const [connected, setConnected] = useState(true);

    useEffect(() => {
        const checkHealth = async () => {
            try {
                await api.get('/health');
                setConnected(true);
            } catch {
                setConnected(false);
            }
        };

        checkHealth();
        const interval = setInterval(checkHealth, 30000); // Check every 30s
        return () => clearInterval(interval);
    }, []);

    return (
        <div className="flex items-center gap-2 text-[11px] uppercase tracking-widest font-bold">
            {connected ? (
                <>
                    <div className="w-1.5 h-1.5 rounded-full bg-emerald-500 animate-pulse shadow-[0_0_8px_rgba(16,185,129,0.8)]"></div>
                    <span className="text-emerald-500 hidden sm:inline-block">Connected</span>
                </>
            ) : (
                <>
                    <div className="w-1.5 h-1.5 rounded-full bg-rose-500 shadow-[0_0_8px_rgba(244,63,94,0.8)]"></div>
                    <span className="text-rose-500 hidden sm:inline-block">Offline</span>
                </>
            )}
        </div>
    );
};

export default function Layout() {
    const location = useLocation();
    // State management with localStorage persistence
    const [isCollapsed, setIsCollapsed] = useState(() => {
        const saved = localStorage.getItem('zeroshield_sidebar_collapsed');
        return saved === 'true';
    });
    const [isMobileOpen, setIsMobileOpen] = useState(false);

    useEffect(() => {
        localStorage.setItem('zeroshield_sidebar_collapsed', isCollapsed);
    }, [isCollapsed]);

    useEffect(() => {
        const syncPreferences = () => {
            setIsCollapsed(localStorage.getItem('zeroshield_sidebar_collapsed') === 'true');
            document.documentElement.classList.toggle(
                'reduce-motion',
                localStorage.getItem('zeroshield_reduce_motion') === 'true'
            );
        };
        syncPreferences();
        window.addEventListener('zeroshield:preferences', syncPreferences);
        return () => window.removeEventListener('zeroshield:preferences', syncPreferences);
    }, []);

    // Accessibility: Keyboard shortcut (Ctrl/Cmd + B)
    useEffect(() => {
        const handleKeyDown = (e) => {
            if ((e.ctrlKey || e.metaKey) && e.key === 'b') {
                e.preventDefault();
                setIsCollapsed(prev => !prev);
            }
        };
        window.addEventListener('keydown', handleKeyDown);
        return () => window.removeEventListener('keydown', handleKeyDown);
    }, []);

    const toggleSidebar = () => setIsCollapsed(!isCollapsed);
    const currentPage = location.pathname.split('/').filter(Boolean).pop() || 'dashboard';
    const pageTitle = {
        dashboard: 'Overview dashboard',
        endpoints: 'Endpoint monitoring',
        threats: 'Threat detection',
        'ai-analysis': 'AI analysis',
        simulation: 'Attack simulation',
        response: 'Response engine',
        intel: 'Threat intelligence',
        logs: 'Security logs',
        settings: 'Settings',
    }[currentPage] || 'Overview dashboard';

    return (
        <div className="app-shell">
            <Sidebar 
                isCollapsed={isCollapsed} 
                isMobileOpen={isMobileOpen} 
                setIsMobileOpen={setIsMobileOpen} 
            />
            
            <main className="app-main">
                <header className="app-topbar">
                    <div className="topbar-page">
                        <button
                            onClick={toggleSidebar}
                            title="Toggle sidebar (Ctrl+B)"
                            className="sidebar-toggle hidden md:flex"
                            aria-label="Toggle sidebar"
                        >
                            <PanelLeft size={17} />
                        </button>
                        <button
                            onClick={() => setIsMobileOpen(true)}
                            className="sidebar-toggle flex md:hidden"
                            aria-label="Open navigation"
                        >
                            <Menu size={18} />
                        </button>
                        <span className="topbar-context">Workspace</span>
                        <span className="topbar-divider">/</span>
                        <span className="topbar-current">{pageTitle}</span>
                    </div>
                    <div className="topbar-actions">
                        <HealthStatus />
                        <NotificationDropdown />
                    </div>
                </header>
                <div className="app-content">
                    <Outlet />
                </div>
            </main>

            {isMobileOpen && (
                <div 
                    className="sidebar-backdrop"
                    onClick={() => setIsMobileOpen(false)}
                />
            )}
        </div>
    );
}
