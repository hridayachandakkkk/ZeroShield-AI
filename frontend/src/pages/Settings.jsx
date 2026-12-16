import React, { useEffect, useState } from 'react';
import { Monitor, SlidersHorizontal, Sparkles, Bell, Mail } from 'lucide-react';
import { api } from '../services/api';

const SIDEBAR_KEY = 'zeroshield_sidebar_collapsed';
const MOTION_KEY = 'zeroshield_reduce_motion';

export default function Settings() {
  const [compactSidebar, setCompactSidebar] = useState(() => localStorage.getItem(SIDEBAR_KEY) === 'true');
  const [reduceMotion, setReduceMotion] = useState(() => localStorage.getItem(MOTION_KEY) === 'true');
  const [notifications, setNotifications] = useState({
    inAppEnabled: true,
    emailEnabled: false,
    minimumSeverity: 'high',
    endpointOfflineEnabled: true,
    investigationCompletedEnabled: true,
  });
  const [notificationError, setNotificationError] = useState('');
  const [notificationStatus, setNotificationStatus] = useState('');

  useEffect(() => {
    api.get('/notifications/preferences')
      .then((preferences) => setNotifications((current) => ({ ...current, ...preferences })))
      .catch((error) => setNotificationError(error.message || 'Notification preferences could not be loaded.'));
  }, []);

  const updatePreference = (key, value, setter) => {
    localStorage.setItem(key, String(value));
    setter(value);
    window.dispatchEvent(new CustomEvent('zeroshield:preferences', {
      detail: { compactSidebar: key === SIDEBAR_KEY ? value : compactSidebar },
    }));
  };

  const updateNotificationPreference = async (key, value) => {
    const updated = { ...notifications, [key]: value };
    setNotifications(updated);
    setNotificationError('');
    setNotificationStatus('');
    try {
      const saved = await api.put('/notifications/preferences', { [key]: value });
      setNotifications((current) => ({ ...current, ...saved }));
      setNotificationStatus('Notification preferences saved.');
    } catch (error) {
      setNotificationError(error.message || 'Notification preferences could not be saved.');
    }
  };

  return (
    <div className="workspace-page">
      <header className="module-heading">
        <p className="eyebrow"><span className="eyebrow-line" /> WORKSPACE / PREFERENCES</p>
        <h1>Make it<br /><span>yours.</span></h1>
        <p className="module-intro">Tune how ZeroShield AI looks and responds in this browser.</p>
      </header>

      <section className="settings-list">
        <div className="settings-section-title"><SlidersHorizontal size={17} /><span>Interface</span></div>
        <label className="settings-row">
          <span className="settings-icon"><Monitor size={18} /></span>
          <span className="settings-copy">
            <strong>Compact navigation</strong>
            <small>Collapse the sidebar to icons to give your workspace more room.</small>
          </span>
          <input
            type="checkbox"
            checked={compactSidebar}
            onChange={(event) => updatePreference(SIDEBAR_KEY, event.target.checked, setCompactSidebar)}
            aria-label="Compact navigation"
          />
        </label>
        <label className="settings-row">
          <span className="settings-icon"><Sparkles size={18} /></span>
          <span className="settings-copy">
            <strong>Reduce motion</strong>
            <small>Minimize interface animation and transitions.</small>
          </span>
          <input
            type="checkbox"
            checked={reduceMotion}
            onChange={(event) => updatePreference(MOTION_KEY, event.target.checked, setReduceMotion)}
            aria-label="Reduce motion"
          />
        </label>
        <p className="settings-note">Preferences are saved in this browser. Security data and account settings remain managed by your backend.</p>
      </section>

      <section className="settings-list mt-8">
        <div className="settings-section-title"><Bell size={17} /><span>Security notifications</span></div>
        <label className="settings-row">
          <span className="settings-icon"><Bell size={18} /></span>
          <span className="settings-copy">
            <strong>In-app notifications</strong>
            <small>Persist important incident, investigation, and endpoint status alerts in this account.</small>
          </span>
          <input type="checkbox" checked={notifications.inAppEnabled} onChange={(event) => updateNotificationPreference('inAppEnabled', event.target.checked)} aria-label="In-app notifications" />
        </label>
        <label className="settings-row">
          <span className="settings-icon"><Mail size={18} /></span>
          <span className="settings-copy">
            <strong>Email notifications</strong>
            <small>Off by default. Requires server SMTP configuration and sends only concise summaries.</small>
          </span>
          <input type="checkbox" checked={notifications.emailEnabled} onChange={(event) => updateNotificationPreference('emailEnabled', event.target.checked)} aria-label="Email notifications" />
        </label>
        <label className="settings-row">
          <span className="settings-icon"><SlidersHorizontal size={18} /></span>
          <span className="settings-copy">
            <strong>Minimum incident severity</strong>
            <small>Choose the minimum severity for incident and resolution notifications.</small>
          </span>
          <select value={notifications.minimumSeverity} onChange={(event) => updateNotificationPreference('minimumSeverity', event.target.value)} aria-label="Minimum incident severity">
            <option value="low">Low</option>
            <option value="medium">Medium</option>
            <option value="high">High</option>
            <option value="critical">Critical</option>
          </select>
        </label>
        <label className="settings-row">
          <span className="settings-icon"><Monitor size={18} /></span>
          <span className="settings-copy">
            <strong>Endpoint offline and reconnect alerts</strong>
            <small>Notify when an enrolled device stops heartbeating or reconnects.</small>
          </span>
          <input type="checkbox" checked={notifications.endpointOfflineEnabled} onChange={(event) => updateNotificationPreference('endpointOfflineEnabled', event.target.checked)} aria-label="Endpoint status notifications" />
        </label>
        <label className="settings-row">
          <span className="settings-icon"><Sparkles size={18} /></span>
          <span className="settings-copy">
            <strong>AI investigation completion</strong>
            <small>Notify when an incident investigation report is saved.</small>
          </span>
          <input type="checkbox" checked={notifications.investigationCompletedEnabled} onChange={(event) => updateNotificationPreference('investigationCompletedEnabled', event.target.checked)} aria-label="Investigation completion notifications" />
        </label>
        {notificationStatus && <p role="status" className="settings-note">{notificationStatus}</p>}
        {notificationError && <p role="alert" className="settings-note text-rose-400">{notificationError}</p>}
      </section>
    </div>
  );
}
