import { Clock3, Radio, Square } from 'lucide-react';
import type { SimulationEvent } from '../../services/simulationService';
import TrafficChart from './TrafficChart';
import EventFeed from './EventFeed';
import Scorecard from './Scorecard';

type RunStatus = 'Idle' | 'Running' | 'Detected' | 'Contained' | 'Complete';

interface RunPanelProps {
  events: SimulationEvent[];
  scenarioName: string;
  elapsedMs: number;
  running: boolean;
  onStop: () => void;
}

function getStatus(events: SimulationEvent[]): RunStatus {
  if (events.some((event) => event.type === 'attack_ended')) return 'Complete';
  if (events.some((event) => event.type === 'response' && [
    'waf_rule_enabled',
    'ip_blocked',
    'account_locked',
  ].includes(event.action ?? ''))) return 'Contained';
  if (events.some((event) => event.type === 'detection')) return 'Detected';
  if (events.length > 0) return 'Running';
  return 'Idle';
}

function formatElapsed(milliseconds: number) {
  const seconds = Math.floor(milliseconds / 1000);
  return `${String(Math.floor(seconds / 60)).padStart(2, '0')}:${String(seconds % 60).padStart(2, '0')}`;
}

export default function RunPanel({ events, scenarioName, elapsedMs, running, onStop }: RunPanelProps) {
  const status = getStatus(events);
  const startTs = events.find((event) => event.action === 'scenario_started')?.ts;
  const complete = events.some((event) => event.type === 'attack_ended');
  const statusColor = status === 'Complete'
    ? 'text-emerald-400 bg-emerald-500/10 border-emerald-500/20'
    : status === 'Contained'
      ? 'text-cyan-300 bg-cyan-500/10 border-cyan-500/20'
      : status === 'Detected'
        ? 'text-amber-400 bg-amber-500/10 border-amber-500/20'
        : status === 'Running'
          ? 'text-[#00f0ff] bg-[#00f0ff]/10 border-[#00f0ff]/20'
          : 'text-slate-400 bg-slate-500/10 border-slate-500/20';

  return (
    <section className="bg-[#131a2b] border border-white/[0.05] rounded-xl p-5 md:p-6 mb-8">
      <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4 mb-5">
        <div>
          <div className="flex items-center gap-2 mb-1">
            <Radio className="w-4 h-4 text-[#00f0ff]" />
            <h2 className="text-lg font-bold text-white">Live Run Panel</h2>
          </div>
          <p className="text-xs text-slate-500">{scenarioName}</p>
        </div>
        <div className="flex flex-wrap items-center gap-3">
          <span className={`inline-flex items-center gap-2 rounded-md border px-2.5 py-1.5 text-[10px] font-bold uppercase tracking-wider ${statusColor}`}>
            <span className={`w-1.5 h-1.5 rounded-full bg-current ${running ? 'animate-pulse' : ''}`} />
            {status}
          </span>
          <span className="inline-flex items-center gap-1.5 text-xs font-mono text-slate-300">
            <Clock3 className="w-3.5 h-3.5 text-slate-500" />
            {formatElapsed(elapsedMs)}
          </span>
          {running && (
            <button
              type="button"
              onClick={onStop}
              className="inline-flex items-center gap-1.5 rounded-lg border border-rose-500/40 px-3 py-1.5 text-xs font-semibold text-rose-400 hover:bg-rose-500/10 transition-colors"
            >
              <Square className="w-3 h-3 fill-current" />
              Stop
            </button>
          )}
        </div>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-2 gap-4 mb-4">
        <TrafficChart events={events} startTs={startTs} />
        <EventFeed events={events} />
      </div>

      {complete && <Scorecard events={events} />}
    </section>
  );
}
