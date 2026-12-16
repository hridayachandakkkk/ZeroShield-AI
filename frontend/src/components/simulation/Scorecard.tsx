import { useMemo } from 'react';
import { CheckCircle2, CircleAlert, XCircle } from 'lucide-react';
import type { SimulationEvent } from '../../services/simulationService';

type MetricStatus = 'pass' | 'warn' | 'fail';

interface Metric {
  label: string;
  value: string;
  status: MetricStatus;
}

interface ScorecardProps {
  events: SimulationEvent[];
}

function statusFor(value: number | null, passAt: number, warnAt: number, lowerIsBetter = true): MetricStatus {
  if (value === null) return 'fail';
  if (lowerIsBetter) return value <= passAt ? 'pass' : value <= warnAt ? 'warn' : 'fail';
  return value >= passAt ? 'pass' : value >= warnAt ? 'warn' : 'fail';
}

function statusPresentation(status: MetricStatus) {
  if (status === 'pass') {
    return { label: 'PASS', color: 'text-emerald-400 bg-emerald-500/10 border-emerald-500/20', Icon: CheckCircle2 };
  }
  if (status === 'warn') {
    return { label: 'WARN', color: 'text-amber-400 bg-amber-500/10 border-amber-500/20', Icon: CircleAlert };
  }
  return { label: 'FAIL', color: 'text-rose-400 bg-rose-500/10 border-rose-500/20', Icon: XCircle };
}

function calculateMetrics(events: SimulationEvent[]): Metric[] {
  const start = events.find((event) => event.action === 'scenario_started');
  const detection = events.find((event) => event.type === 'detection');
  const contained = events.find((event) => event.type === 'response' && [
    'waf_rule_enabled',
    'ip_blocked',
    'account_locked',
  ].includes(event.action ?? ''));
  const elapsedToDetect = start && detection ? detection.ts - start.ts : null;
  const elapsedToRespond = detection && contained ? contained.ts - detection.ts : null;
  const detectionRateAction = detection?.action?.match(/detection_rate:(\d+(?:\.\d+)?)/);
  const detectionRate = detectionRateAction ? Number(detectionRateAction[1]) : null;
  const falsePositives = events.filter((event) => event.type === 'response' && event.action === 'false_positive').length;
  const impactSamples = events
    .filter((event) => event.type === 'rate_sample')
    .map((event) => event.action?.match(/impact:p95=(\d+(?:\.\d+)?);failed=(\d+(?:\.\d+)?)/))
    .filter((match): match is RegExpMatchArray => match !== null && match !== undefined);
  const p95Latency = impactSamples.length
    ? Math.max(...impactSamples.map((sample) => Number(sample[1])))
    : null;
  const failedPercent = impactSamples.length
    ? Math.max(...impactSamples.map((sample) => Number(sample[2])))
    : null;

  return [
    {
      label: 'Time to detect',
      value: elapsedToDetect === null ? 'Not detected' : `${elapsedToDetect} ms`,
      status: statusFor(elapsedToDetect, 1500, 3000),
    },
    {
      label: 'Time to respond',
      value: elapsedToRespond === null ? 'No response' : `${elapsedToRespond} ms`,
      status: statusFor(elapsedToRespond, 1000, 2000),
    },
    {
      label: 'Detection rate',
      value: detectionRate === null ? 'N/A' : `${detectionRate}%`,
      status: statusFor(detectionRate, 90, 75, false),
    },
    {
      label: 'False positives',
      value: `${falsePositives}`,
      status: statusFor(falsePositives, 0, 1),
    },
    {
      label: 'Legitimate-user p95 latency',
      value: p95Latency === null ? 'N/A' : `${p95Latency} ms`,
      status: statusFor(p95Latency, 200, 350),
    },
    {
      label: 'Legitimate requests failed',
      value: failedPercent === null ? 'N/A' : `${failedPercent}%`,
      status: statusFor(failedPercent, 1, 3),
    },
  ];
}

export default function Scorecard({ events }: ScorecardProps) {
  const metrics = useMemo(() => calculateMetrics(events), [events]);

  return (
    <section className="bg-[#131a2b] border border-white/[0.05] rounded-xl p-5 md:p-6">
      <div className="mb-4">
        <h2 className="text-lg font-bold text-white">Scorecard</h2>
        <p className="text-xs text-slate-500 mt-1">Run metrics calculated from simulated events</p>
      </div>
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-3 gap-3">
        {metrics.map((metric) => {
          const presentation = statusPresentation(metric.status);
          const Icon = presentation.Icon;
          return (
            <div key={metric.label} className="rounded-lg border border-white/[0.05] bg-[#0a0f1c]/70 p-4">
              <div className="flex items-start justify-between gap-2 mb-3">
                <p className="text-xs text-slate-400">{metric.label}</p>
                <span className={`inline-flex items-center gap-1 rounded px-1.5 py-0.5 border text-[9px] font-bold tracking-wider ${presentation.color}`}>
                  <Icon className="w-3 h-3" />
                  {presentation.label}
                </span>
              </div>
              <p className="text-xl font-semibold text-white">{metric.value}</p>
            </div>
          );
        })}
      </div>
    </section>
  );
}
