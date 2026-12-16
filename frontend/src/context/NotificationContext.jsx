import React, { useState, useEffect, useCallback, useRef } from 'react';
import { ShieldAlert, Cpu, Activity, Info, X } from 'lucide-react';
import { api } from '../services/api';
import { connectAuthenticatedSocket } from '../services/socket';
import { NotificationContext } from './notificationContextValue';

function toNotification(value) {
    return {
        ...value,
        id: String(value._id || value.id),
        timestamp: value.timestamp || value.createdAt,
        read: Boolean(value.readAt || value.read)
    };
}

export const NotificationProvider = ({ children }) => {
    const [notifications, setNotifications] = useState([]);
    const [unreadCount, setUnreadCount] = useState(0);
    const [toasts, setToasts] = useState([]);
    const seenIds = useRef(new Set());

    const receiveNotification = useCallback((value) => {
        const notification = toNotification(value);
        if (seenIds.current.has(notification.id)) return;
        seenIds.current.add(notification.id);
        setNotifications((previous) => {
            return [notification, ...previous].slice(0, 100);
        });
        if (!notification.read) setUnreadCount((count) => count + 1);
        setToasts((previous) => [notification, ...previous].slice(0, 4));
        setTimeout(() => setToasts((previous) => previous.filter((item) => item.id !== notification.id)), 6000);
    }, []);

    const refresh = useCallback(async () => {
        const result = await api.get('/notifications?limit=100');
        const items = Array.isArray(result.items) ? result.items.map(toNotification) : [];
        for (const item of items) seenIds.current.add(item.id);
        setNotifications(items);
        setUnreadCount(Number.isInteger(result.unreadCount) ? result.unreadCount : items.filter((item) => !item.read).length);
    }, []);

    useEffect(() => {
        let active = true;
        api.get('/notifications?limit=100').then((result) => {
            if (!active) return;
            const items = Array.isArray(result.items) ? result.items.map(toNotification) : [];
            for (const item of items) seenIds.current.add(item.id);
            setNotifications((current) => {
                const loadedIds = new Set(items.map((item) => item.id));
                return [...items, ...current.filter((item) => !loadedIds.has(item.id))].slice(0, 100);
            });
            setUnreadCount(Number.isInteger(result.unreadCount) ? result.unreadCount : items.filter((item) => !item.read).length);
        }).catch((error) => console.error('Failed to load notifications:', error));
        let socket;
        try {
            socket = connectAuthenticatedSocket();
            socket.on('notification:new', receiveNotification);
        } catch (error) {
            console.error('Live notifications are unavailable:', error);
        }
        return () => {
            active = false;
            if (socket) socket.disconnect();
        };
    }, [receiveNotification]);

    const markAsRead = async (id) => {
        const current = notifications.find((item) => item.id === id);
        if (!current || current.read) return;
        await api.post('/notifications/read', { id });
        setNotifications((items) => items.map((item) => item.id === id ? { ...item, read: true, readAt: new Date().toISOString() } : item));
        setUnreadCount((count) => Math.max(0, count - 1));
    };

    const markAllAsRead = async () => {
        await api.post('/notifications/read-all');
        setNotifications((items) => items.map((item) => ({ ...item, read: true, readAt: new Date().toISOString() })));
        setUnreadCount(0);
    };

    const removeToast = (id) => setToasts((items) => items.filter((item) => item.id !== id));

    const getIcon = (type, severity) => {
        const colorClass = severity === 'critical' ? 'text-rose-500' : severity === 'high' || severity === 'warning' ? 'text-amber-500' : 'text-sky-500';
        switch (type) {
            case 'incident_created': return <ShieldAlert className={`w-4 h-4 ${colorClass}`} />;
            case 'investigation_completed': return <Cpu className={`w-4 h-4 ${colorClass}`} />;
            case 'endpoint_offline':
            case 'endpoint_reconnected': return <Activity className={`w-4 h-4 ${colorClass}`} />;
            default: return <Info className={`w-4 h-4 ${colorClass}`} />;
        }
    };

    return (
        <NotificationContext.Provider value={{
            notifications,
            unreadCount,
            markAsRead,
            markAllAsRead,
            getIcon,
            refresh
        }}>
            {children}
            <div className="fixed top-6 right-6 z-[100] flex flex-col gap-3 pointer-events-none w-80 md:w-96">
                {toasts.map((toast) => (
                    <div
                        key={`toast-${toast.id}`}
                        className="pointer-events-auto relative p-4 rounded-[20px] border border-white/[0.08] bg-[rgba(30,35,50,0.9)] backdrop-blur-xl flex items-start gap-4"
                    >
                        <div className="shrink-0 w-10 h-10 rounded-[12px] flex items-center justify-center bg-white/10">
                            {getIcon(toast.type, toast.severity)}
                        </div>
                        <div className="flex-1 min-w-0 pr-5">
                            <h4 className="text-[15px] font-semibold text-white">{toast.title}</h4>
                            <p className="text-[13px] text-white/70 leading-snug line-clamp-2">{toast.message}</p>
                        </div>
                        <button onClick={() => removeToast(toast.id)} aria-label="Dismiss notification" className="absolute right-3 top-3 p-1 rounded-full text-white/70">
                            <X className="w-3.5 h-3.5" />
                        </button>
                    </div>
                ))}
            </div>
        </NotificationContext.Provider>
    );
};
