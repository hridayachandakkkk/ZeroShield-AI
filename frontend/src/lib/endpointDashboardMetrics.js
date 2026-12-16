export function getEndpointMetricSeries(devices) {
  if (!Array.isArray(devices)) return [];
  return devices.map((device) => ({
    name: device.hostName,
    cpu: device.latestTelemetry?.cpuPercent ?? null,
    memory: device.latestTelemetry?.memoryUsagePercent ?? null,
    disk: device.latestTelemetry?.diskUsagePercent ?? null
  })).filter((device) => [device.cpu, device.memory, device.disk].some(Number.isFinite));
}
