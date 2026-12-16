export interface AgentLaunchState {
  readonly paseoAgentId: string;
  readonly provider: string;
  readonly grimselAgentId?: string;
  readonly lastSuccessAtMs?: number;
  readonly lastError: string | null;
  readonly lastErrorAtMs?: number;
}

export interface LaunchStateTracker {
  recordSuccess(params: {
    paseoAgentId: string;
    provider: string;
    grimselAgentId: string;
    atMs?: number;
  }): void;
  recordFailure(params: {
    paseoAgentId: string;
    provider: string;
    error: string;
    atMs?: number;
  }): void;
  getState(paseoAgentId: string): AgentLaunchState | undefined;
  clear(paseoAgentId: string): void;
}

export function createLaunchStateTracker(): LaunchStateTracker {
  const states = new Map<string, AgentLaunchState>();

  return {
    recordSuccess(params): void {
      states.set(params.paseoAgentId, {
        paseoAgentId: params.paseoAgentId,
        provider: params.provider,
        grimselAgentId: params.grimselAgentId,
        lastSuccessAtMs: params.atMs ?? Date.now(),
        lastError: null,
      });
    },

    recordFailure(params): void {
      const prev = states.get(params.paseoAgentId);
      states.set(params.paseoAgentId, {
        paseoAgentId: params.paseoAgentId,
        provider: params.provider,
        grimselAgentId: prev?.grimselAgentId,
        lastSuccessAtMs: prev?.lastSuccessAtMs,
        lastError: params.error,
        lastErrorAtMs: params.atMs ?? Date.now(),
      });
    },

    getState(paseoAgentId: string): AgentLaunchState | undefined {
      return states.get(paseoAgentId);
    },

    clear(paseoAgentId: string): void {
      states.delete(paseoAgentId);
    },
  };
}
