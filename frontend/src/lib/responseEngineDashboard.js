export const DEFAULT_HEARTBEAT_TIMEOUT_MS = 90_000;

export function isEndpointOnline(device, now = Date.now()) {
  const heartbeat = Date.parse(device?.lastHeartbeat || '');
  const timeout = Number.isSafeInteger(device?.heartbeatTimeoutMs)
    ? device.heartbeatTimeoutMs
    : DEFAULT_HEARTBEAT_TIMEOUT_MS;
  const age = now - heartbeat;
  return Number.isFinite(heartbeat) && age >= 0 && age < timeout;
}

export function getAvailableTelemetryValue(value, suffix = '') {
  return typeof value === 'number' && Number.isFinite(value) ? `${value.toFixed(1)}${suffix}` : 'Unavailable';
}
