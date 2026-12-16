export type SimulationScenario = 'injection' | 'ddos' | 'bruteforce';

export type SimulationEventType =
  | 'attack_started'
  | 'rate_sample'
  | 'detection'
  | 'response'
  | 'attack_ended';

export interface SimulationEvent {
  ts: number;
  simId: string;
  scenario: SimulationScenario;
  type: SimulationEventType;
  message: string;
  rps?: number;
  action?: string;
}

export function startSimulation(scenario: SimulationScenario): string;
export function stopSimulation(): void;
export function subscribe(callback: (event: SimulationEvent) => void): () => void;
