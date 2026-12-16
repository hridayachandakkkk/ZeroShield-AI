/**
 * @typedef {'injection' | 'ddos' | 'bruteforce'} SimulationScenario
 * @typedef {'attack_started' | 'rate_sample' | 'detection' | 'response' | 'attack_ended'} SimulationEventType
 * @typedef {{
 *   ts: number,
 *   simId: string,
 *   scenario: SimulationScenario,
 *   type: SimulationEventType,
 *   message: string,
 *   rps?: number,
 *   action?: string
 * }} SimulationEvent
 * @typedef {(event: SimulationEvent) => void} SimulationListener
 */

/** @type {Set<SimulationListener>} */
const listeners = new Set();
/** @type {{ simId: string, scenario: SimulationScenario, timers: number[], ended: boolean } | null} */
let activeRun = null;

const scenarioNames = {
  injection: 'API Injection Attack',
  ddos: 'DDoS Traffic Spike',
  bruteforce: 'Brute Force Login Attack',
};

function emit(run, type, message, extra = {}) {
  if (activeRun !== run || run.ended) return;

  const event = {
    ts: Date.now(),
    simId: run.simId,
    scenario: run.scenario,
    type,
    message,
    ...extra,
  };
  listeners.forEach((listener) => listener(event));

  if (type === 'attack_ended') {
    run.ended = true;
    run.timers.forEach((timer) => window.clearTimeout(timer));
    activeRun = null;
  }
}

function schedule(run, offset, type, message, extra) {
  const timer = window.setTimeout(() => emit(run, type, message, extra), offset);
  run.timers.push(timer);
}

function makeEvents(scenario) {
  if (scenario === 'injection') {
    const events = [
      {
        offset: 100,
        type: 'rate_sample',
        message: 'Legitimate API traffic: 86 requests per second.',
        extra: { rps: 86, action: 'impact:p95=104;failed=0.2' },
      },
      {
        offset: 4050,
        type: 'rate_sample',
        message: 'Legitimate API traffic remains stable during the simulation.',
        extra: { rps: 91, action: 'impact:p95=118;failed=0.4' },
      },
    ];
    const outcomes = ['blocked', 'blocked', 'blocked', 'slipped', 'blocked', 'blocked', 'blocked', 'slipped'];

    outcomes.forEach((outcome, index) => {
      const offset = 350 + index * 480;
      events.push({
        offset,
        type: 'attack_started',
        message: `Injection payload ${index + 1}/8 sent to localhost API route${outcome === 'slipped' ? ', payload passed the first filter' : ''}.`,
        extra: { action: 'attempt' },
      });
      if (outcome === 'blocked') {
        events.push({
          offset: offset + 160,
          type: 'response',
          message: `Payload ${index + 1} blocked by the API validation layer.`,
          extra: { action: 'blocked_attempt' },
        });
      }
    });

    events.push(
      {
        offset: 4300,
        type: 'detection',
        message: 'Injection pattern detected: 6 of 8 payloads blocked before containment.',
        extra: { action: 'detection_rate:75' },
      },
      {
        offset: 4850,
        type: 'response',
        message: 'Adaptive WAF rule enabled for the localhost API route.',
        extra: { action: 'waf_rule_enabled' },
      },
      {
        offset: 6800,
        type: 'attack_ended',
        message: 'API injection simulation completed.',
        extra: {},
      },
    );
    return events;
  }

  if (scenario === 'ddos') {
    const samples = [
      [250, 32, 'impact:p95=92;failed=0.1'],
      [700, 210, 'impact:p95=108;failed=0.2'],
      [1150, 560, 'impact:p95=148;failed=0.7'],
      [1600, 980, 'impact:p95=205;failed=1.4'],
      [2050, 1320, 'impact:p95=278;failed=2.1'],
      [2800, 1180, 'impact:p95=244;failed=1.8'],
      [3250, 610, 'impact:p95=176;failed=0.9'],
      [3700, 175, 'impact:p95=121;failed=0.3'],
      [4150, 46, 'impact:p95=96;failed=0.1'],
    ];

    return [
      {
        offset: 100,
        type: 'attack_started',
        message: 'DDoS traffic simulation started against the localhost load balancer.',
        extra: { action: 'scenario_started' },
      },
      ...samples.map(([offset, rps, action]) => ({
        offset,
        type: 'rate_sample',
        message: `Inbound request rate: ${rps} requests per second.`,
        extra: { rps, action },
      })),
      {
        offset: 2250,
        type: 'detection',
        message: 'Traffic anomaly detected after the request rate exceeded the protection threshold.',
        extra: { action: 'detection_rate:94' },
      },
      {
        offset: 3050,
        type: 'response',
        message: 'Source traffic rate-limited and simulated source IP blocked.',
        extra: { action: 'ip_blocked' },
      },
      {
        offset: 5000,
        type: 'attack_ended',
        message: 'DDoS traffic simulation completed; request rate returned to baseline.',
        extra: {},
      },
    ];
  }

  const events = [{
    offset: 100,
    type: 'attack_started',
    message: 'Credential stuffing simulation started against the localhost login route.',
    extra: { action: 'scenario_started' },
  }, {
    offset: 200,
    type: 'rate_sample',
    message: 'Legitimate login traffic: 24 requests per second.',
    extra: { rps: 24, action: 'impact:p95=126;failed=0.3' },
  }, {
    offset: 4700,
    type: 'rate_sample',
    message: 'Legitimate login traffic recovered after account protection.',
    extra: { rps: 27, action: 'impact:p95=164;failed=0.8' },
  }];

  for (let attempt = 1; attempt <= 10; attempt += 1) {
    const offset = attempt <= 5 ? 300 + attempt * 300 : 2500 + (attempt - 6) * 400;
    events.push({
      offset,
      type: 'attack_started',
      message: `Failed login attempt ${attempt}/10 submitted to localhost.`,
      extra: { action: 'attempt' },
    });
    events.push({
      offset: offset + 100,
      type: 'response',
      message: `Login attempt ${attempt} rejected${attempt > 5 ? ' by the account lock' : ''}.`,
      extra: { action: 'attempt_rejected' },
    });
  }

  events.push(
    {
      offset: 1950,
      type: 'detection',
      message: 'Repeated failed logins detected; credential stuffing pattern confirmed.',
      extra: { action: 'detection_rate:100' },
    },
    {
      offset: 2250,
      type: 'response',
      message: 'Target account locked and further login attempts rejected.',
      extra: { action: 'account_locked' },
    },
    {
      offset: 5100,
      type: 'attack_ended',
      message: 'Brute force login simulation completed.',
      extra: {},
    },
  );
  return events;
}

/**
 * @param {SimulationScenario} scenario
 * @returns {string} Simulation ID
 */
export function startSimulation(scenario) {
  if (!Object.prototype.hasOwnProperty.call(scenarioNames, scenario)) {
    throw new Error(`Unsupported simulation scenario: ${scenario}`);
  }

  if (activeRun) stopSimulation();

  const run = {
    simId: `sim-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
    scenario,
    timers: [],
    ended: false,
  };
  activeRun = run;

  emit(run, 'attack_started', `${scenarioNames[scenario]} started against localhost.`, {
    action: 'scenario_started',
  });
  makeEvents(scenario).forEach(({ offset, type, message, extra }) => {
    schedule(run, offset, type, message, extra);
  });

  return run.simId;
}

export function stopSimulation() {
  if (!activeRun) return;
  const run = activeRun;
  run.timers.forEach((timer) => window.clearTimeout(timer));
  run.timers = [];
  emit(run, 'attack_ended', `${scenarioNames[run.scenario]} stopped by the operator.`, {
    action: 'stopped',
  });
}

/**
 * @param {SimulationListener} callback
 * @returns {() => void} Unsubscribe callback
 */
export function subscribe(callback) {
  listeners.add(callback);
  return () => listeners.delete(callback);
}
