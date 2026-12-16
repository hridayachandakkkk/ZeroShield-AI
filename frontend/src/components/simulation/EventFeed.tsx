import { Activity, CheckCircle2, ShieldAlert } from 'lucide-react';
import type { SimulationEvent } from '../../services/simulationService';

interface EventFeedProps {
  events: SimulationEvent[];
}

function formatTime(ts: number) {
  return new Date(ts).toLocaleTimeString([], { hour12: false });
}

export default function EventFeed({ events }: EventFeedProps) {
  return (
    <div className="bg-[#111827]/70 border border-white/[0.05] rounded-lg p-4">
      <div className="flex items-center justify-between mb-3">
        <h3 className="text-sm font-semibold text-slate-200">Live event feed</h3>
        <span className="text-xs text-slate-500">{events.length} events</span>
      </div>
      <div className="h-56 overflow-y-auto pr-1 space-y-2" aria-live="polite">
        {events.length === 0 && (
          <p className="text-xs text-slate-600 py-4 text-center">Waiting for simulation events...</p>
        )}
        {[...events].reverse().map((event, index) => {
          const category = event.type === 'detection'
            ? 'detection'
            : event.type === 'response'
              ? 'response'
              : 'info';
          const EventIcon = category === 'detection'
            ? ShieldAlert
            : category === 'response'
              ? CheckCircle2
              : Activity;
          const categoryStyle = category === 'detection'
            ? 'text-amber-400'
            : category === 'response'
              ? 'text-emerald-400'
              : 'text-slate-400';

          return (
            <div key={`${event.simId}-${event.ts}-${index}`} className="flex gap-2.5 rounded-md border border-white/[0.04] bg-[#0a0f1c]/70 p-2.5">
              <EventIcon className={`w-3.5 h-3.5 mt-0.5 shrink-0 ${categoryStyle}`} />
              <div className="min-w-0 flex-1">
                <div className="flex flex-wrap items-center gap-2 mb-1">
                  <time className="text-[10px] font-mono text-slate-500">{formatTime(event.ts)}</time>
                  <span className={`text-[9px] uppercase tracking-wider font-bold ${categoryStyle}`}>{category}</span>
                  <span className="px-1.5 py-0.5 rounded bg-[#00f0ff]/10 text-[#00f0ff] text-[8px] font-bold tracking-wider">SIMULATED</span>
                </div>
                <p className="text-xs leading-relaxed text-slate-300 break-words">{event.message}</p>
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}
