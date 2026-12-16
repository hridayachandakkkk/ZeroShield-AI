import { KeyRound, Play, Target, Zap, Loader2 } from 'lucide-react';
import type { SimulationScenario } from '../../services/simulationService';

interface ScenarioCardProps {
  id: SimulationScenario;
  title: string;
  description: string;
  icon: 'zap' | 'target' | 'lock';
  active: boolean;
  disabled: boolean;
  running: boolean;
  onRun: () => void;
}

const icons = {
  zap: Zap,
  target: Target,
  lock: KeyRound,
};

export default function ScenarioCard({
  title,
  description,
  icon,
  active,
  disabled,
  running,
  onRun,
}: ScenarioCardProps) {
  const Icon = icons[icon];

  return (
    <div className={`bg-[#131a2b] border rounded-xl p-6 flex flex-col transition-all ${
      active ? 'border-[#00f0ff]/50 shadow-[0_0_22px_rgba(0,240,255,0.08)]' : 'border-white/[0.05]'
    }`}>
      <Icon className="w-6 h-6 text-[#00f0ff] mb-4" />
      <h3 className="text-lg font-bold text-white mb-1">{title}</h3>
      <p className="text-sm text-slate-500 flex-1 mb-6">{description}</p>
      <button
        onClick={onRun}
        disabled={disabled}
        className={`w-full py-2.5 rounded-lg border text-sm font-medium transition-all flex items-center justify-center gap-2 ${
          disabled
            ? 'bg-transparent border-white/[0.05] text-slate-500 cursor-not-allowed'
            : 'bg-transparent border-white/[0.1] text-slate-300 hover:bg-white/[0.02] hover:border-white/[0.2]'
        }`}
      >
        {running ? <Loader2 className="w-4 h-4 animate-spin" /> : <Play className="w-4 h-4" />}
        {running ? 'Running...' : 'Run Simulation'}
      </button>
    </div>
  );
}
