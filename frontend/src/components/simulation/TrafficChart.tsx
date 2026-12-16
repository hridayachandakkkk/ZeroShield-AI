import {
  CartesianGrid,
  Line,
  LineChart,
  ReferenceLine,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import type { SimulationEvent } from '../../services/simulationService';

interface TrafficChartProps {
  events: SimulationEvent[];
  startTs: number | undefined;
}

export default function TrafficChart({ events, startTs }: TrafficChartProps) {
  const samples = events
    .filter((event) => event.type === 'rate_sample' && typeof event.rps === 'number')
    .map((event) => ({
      elapsed: startTs ? (event.ts - startTs) / 1000 : 0,
      rps: event.rps as number,
    }));
  const detection = events.find((event) => event.type === 'detection');
  const detectionElapsed = detection && startTs ? (detection.ts - startTs) / 1000 : undefined;

  return (
    <div className="bg-[#111827]/70 border border-white/[0.05] rounded-lg p-4 min-w-0">
      <div className="flex items-center justify-between mb-3">
        <h3 className="text-sm font-semibold text-slate-200">Requests per second</h3>
        <span className="text-[10px] uppercase tracking-wider text-slate-500">Live telemetry</span>
      </div>
      <div className="h-56 w-full">
        {samples.length > 0 ? (
          <ResponsiveContainer width="100%" height="100%">
            <LineChart data={samples} margin={{ top: 8, right: 12, bottom: 4, left: -12 }}>
              <CartesianGrid stroke="rgba(148,163,184,0.12)" strokeDasharray="3 3" />
              <XAxis
                dataKey="elapsed"
                type="number"
                domain={['dataMin', 'dataMax']}
                tickFormatter={(value: number) => `${value.toFixed(0)}s`}
                stroke="#64748b"
                tick={{ fill: '#94a3b8', fontSize: 11 }}
              />
              <YAxis
                allowDecimals={false}
                stroke="#64748b"
                tick={{ fill: '#94a3b8', fontSize: 11 }}
              />
              <Tooltip
                contentStyle={{ background: '#0a0f1c', border: '1px solid rgba(255,255,255,0.1)', borderRadius: 8 }}
                labelStyle={{ color: '#94a3b8' }}
                formatter={(value) => [`${value ?? 0} req/s`, 'Traffic']}
                labelFormatter={(value) => `${Number(value).toFixed(1)}s elapsed`}
              />
              {detectionElapsed !== undefined && (
                <ReferenceLine
                  x={detectionElapsed}
                  stroke="#f59e0b"
                  strokeDasharray="4 4"
                  label={{ value: 'Detected', fill: '#fbbf24', fontSize: 10, position: 'insideTopRight' }}
                />
              )}
              <Line
                type="monotone"
                dataKey="rps"
                stroke="#00f0ff"
                strokeWidth={2}
                dot={{ r: 3, fill: '#00f0ff', strokeWidth: 0 }}
                activeDot={{ r: 5, fill: '#00f0ff' }}
                isAnimationActive={false}
              />
            </LineChart>
          </ResponsiveContainer>
        ) : (
          <div className="h-full flex items-center justify-center text-xs text-slate-600">
            Waiting for request-rate samples...
          </div>
        )}
      </div>
    </div>
  );
}
