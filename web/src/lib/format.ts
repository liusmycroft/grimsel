import type {
  CheckOutcome,
  ComparisonVerdict,
  EnvComparisonOutcome,
  GreenlightVerdict,
  ProofScope,
  SideReplayVerdict,
} from '../types/api';

// Rust `grimsel_symcc::config::DEFAULT_MAX_PHYS_HISTORY = (1u64 << 62) - 1 = 4611686018427387903`.
// IEEE-754 double rounds this to 4611686018427388000; any value below this safe threshold is restricted.
const DEFAULT_MAX_PHYS_HISTORY_SAFE = 4_611_686_018_427_386_000;

export function formatNsTime(tsNs?: number | null): string {
  if (!tsNs) return '-';
  const ms = Math.floor(tsNs / 1_000_000);
  const d = new Date(ms);
  if (Number.isNaN(d.getTime())) return '-';
  return d.toLocaleString('zh-CN', {
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hour12: false,
  });
}

export function formatRelativeNs(tsNs?: number | null, nowMs = Date.now()): string {
  if (!tsNs) return '-';
  const diffSec = Math.max(0, Math.floor((nowMs - tsNs / 1_000_000) / 1000));
  if (diffSec < 5) return '刚刚';
  if (diffSec < 60) return `${diffSec}s 前`;
  if (diffSec < 3600) return `${Math.floor(diffSec / 60)}m 前`;
  if (diffSec < 86400) return `${Math.floor(diffSec / 3600)}h 前`;
  return `${Math.floor(diffSec / 86400)}d 前`;
}

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return '0 B';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

export function shortHash(hash?: string | null): string {
  if (!hash) return '-';
  const clean = hash.replace(/^sha256:/, '');
  return clean.length > 12 ? `${clean.slice(0, 12)}` : clean;
}

/** Deterministic lightweight string hash for draft invalidation checks. */
export function hashText(input: string): string {
  let h = 0x811c9dc5;
  for (let i = 0; i < input.length; i += 1) {
    h ^= input.charCodeAt(i);
    h = Math.imul(h, 0x01000193);
  }
  return (h >>> 0).toString(16).padStart(8, '0');
}

export function normalizeDecision(decision: string): 'allow' | 'deny' {
  return String(decision).toLowerCase() === 'allow' ? 'allow' : 'deny';
}

export const HIGH_RISK_ACTIONS = new Set([
  'shell:spawn',
  'shell:exec',
  'fs:delete',
  'http:request',
  'net:connect',
  'websocket:connect',
  'mcp:call',
  'agent:handoff',
]);

export function isHighRiskAction(action: string): boolean {
  const normalized = action.replace(/^Box::Action::"?|"?$/g, '');
  return HIGH_RISK_ACTIONS.has(normalized);
}

/** Checks whether a ProofScope is bounded or physically history-restricted (must map to Inconclusive). */
export function isScopeBoundedOrRestricted(scope?: ProofScope | null): boolean {
  if (!scope) return false;

  const tier = scope.tier_used;
  if (tier) {
    if (typeof tier === 'object' && 'tier3-bounded-k' in tier) {
      return true;
    }
    const tierStr = typeof tier === 'string' ? tier : JSON.stringify(tier);
    const lower = tierStr.toLowerCase();
    if (lower.includes('tier3') || lower.includes('bounded')) {
      return true;
    }
  }

  const cert = scope.bound_certificate;
  if (cert) {
    if (typeof cert === 'string') {
      if (cert.toLowerCase().includes('bounded-fallback') || cert.toLowerCase().includes('boundedfallback')) {
        return true;
      }
    } else if (typeof cert === 'object' && typeof cert.kind === 'string') {
      if (cert.kind.toLowerCase() === 'bounded-fallback') {
        return true;
      }
    }
  }

  if (
    scope.max_phys_history !== undefined &&
    scope.max_phys_history !== null &&
    scope.max_phys_history < DEFAULT_MAX_PHYS_HISTORY_SAFE
  ) {
    return true;
  }

  return false;
}

/** Checks whether a ProofScope carries domain narrowing, provider approximation, or platform contract assumptions. */
export function scopeHasAssumptions(scope?: ProofScope | null): boolean {
  if (!scope) return false;
  if (scope.requested_domain) return true;

  if (scope.provider_tier) {
    const norm = scope.provider_tier.toLowerCase().replace(/[^a-z]/g, '');
    if (
      norm === 'contractoverapprox' ||
      norm === 'uninterpretedcongruence' ||
      norm === 'pointrefined'
    ) {
      return true;
    }
  }

  const pc = scope.platform_contract as Record<string, unknown> | undefined;
  if (pc && Object.values(pc).some((v) => v === true)) {
    return true;
  }

  return false;
}

/** Maps a ProofScope (from an unviolated dimension) to its Greenlight status. */
export function deriveScopeVerdict(scope?: ProofScope | null): GreenlightVerdict {
  if (isScopeBoundedOrRestricted(scope)) return 'inconclusive';
  if (scopeHasAssumptions(scope)) return 'verified-assuming';
  return 'verified';
}

/**
 * Mirrors `grimsel_symcc::classifier::map_to_greenlight_verdict` and `grimsel_analyzer::report::outcome_greenlight_verdict`.
 * For universal queries (`isExistential = false`), `symbolic-sat` and bounded `proved` MUST yield `inconclusive`.
 */
export function deriveGreenlightVerdict(
  outcome: CheckOutcome,
  explicit?: GreenlightVerdict,
  options?: { isExistential?: boolean; spellingSensitive?: boolean },
): GreenlightVerdict {
  if (explicit) return explicit;
  const isExistential = options?.isExistential ?? false;
  const spellingSensitive = options?.spellingSensitive ?? false;

  switch (outcome.status) {
    case 'counterexample':
      return isExistential ? 'verified' : 'not-verified';
    case 'symbolic-sat':
      return isExistential ? 'verified-not-replayed' : 'inconclusive';
    case 'unknown':
      return 'inconclusive';
    case 'proved': {
      const scope = outcome.scope;
      if (isScopeBoundedOrRestricted(scope)) {
        return 'inconclusive';
      }
      const hasAssumptions = scopeHasAssumptions(scope);
      if (isExistential) {
        return hasAssumptions ? 'inconclusive' : 'not-verified';
      }
      if (hasAssumptions) {
        return 'verified-assuming';
      }
      if (spellingSensitive) {
        return 'holds-only-for-these-spellings';
      }
      return 'verified';
    }
  }
}

const VERDICT_SEVERITY_ORDER: Record<GreenlightVerdict, number> = {
  'not-verified': 6,
  inconclusive: 5,
  'verified-not-replayed': 4,
  'holds-only-for-these-spellings': 3,
  'verified-assuming': 2,
  verified: 1,
};

/**
 * Aggregates multiple per-environment Greenlight verdicts using worst-case severity precedence:
 * not-verified > inconclusive > verified-not-replayed > holds-only-for-these-spellings > verified-assuming > verified.
 */
export function aggregateGreenlightVerdict(verdicts: GreenlightVerdict[]): GreenlightVerdict {
  if (verdicts.length === 0) return 'inconclusive';
  let worst: GreenlightVerdict = verdicts[0];
  for (let i = 1; i < verdicts.length; i += 1) {
    if (VERDICT_SEVERITY_ORDER[verdicts[i]] > VERDICT_SEVERITY_ORDER[worst]) {
      worst = verdicts[i];
    }
  }
  return worst;
}

export function normalizeGreenlightVerdict(
  verdict?: ComparisonVerdict,
): GreenlightVerdict | undefined {
  if (!verdict) return undefined;
  if (verdict === 'no_new_access') return 'verified';
  if (verdict === 'new_access') return 'not-verified';
  return verdict;
}

export function aggregateEnvOutcomesVerdict(
  outcomes: EnvComparisonOutcome[],
  explicitTopLevel?: ComparisonVerdict,
): GreenlightVerdict {
  const normalized = normalizeGreenlightVerdict(explicitTopLevel);
  if (normalized) return normalized;
  if (outcomes.length === 0) return 'inconclusive';
  return aggregateGreenlightVerdict(
    outcomes.map((o) => deriveGreenlightVerdict(o.outcome, o.verdict)),
  );
}

/**
 * Resolves Old (existing) vs New (candidate) replay verdicts from `TraceWitness.verdicts`.
 * In `grimsel-symcc`, `check_implies(&new, &existing)` labels `lhs = candidate (new)` and `rhs = existing (old)`.
 */
export function resolveWitnessOldNewVerdicts(verdicts: SideReplayVerdict[]): {
  existingVerdict?: SideReplayVerdict;
  candidateVerdict?: SideReplayVerdict;
} {
  const lower = (v: SideReplayVerdict) => v.label.toLowerCase();

  // Explicit lhs/rhs convention from grimsel-symcc check_implies(&new, &existing)
  const lhs = verdicts.find((v) => lower(v) === 'lhs');
  const rhs = verdicts.find((v) => lower(v) === 'rhs');
  if (lhs || rhs) {
    return { existingVerdict: rhs, candidateVerdict: lhs };
  }

  // Named existing/old vs candidate/new convention
  const existingNamed = verdicts.find(
    (v) => lower(v).includes('existing') || lower(v).includes('old') || lower(v).includes('base'),
  );
  const candidateNamed = verdicts.find(
    (v) => lower(v).includes('candidate') || lower(v).includes('new') || lower(v).includes('draft'),
  );
  if (existingNamed || candidateNamed) {
    return { existingVerdict: existingNamed, candidateVerdict: candidateNamed };
  }

  return {
    existingVerdict: verdicts[0],
    candidateVerdict: verdicts[1],
  };
}

export const GREENLIGHT_META: Record<
  GreenlightVerdict,
  {
    label: string;
    zhLabel: string;
    description: string;
    badgeClass: string;
  }
> = {
  verified: {
    label: 'Verified',
    zhLabel: '已全域证明通过',
    description: '在无假设收窄的完整域内通过 SMT 不可满足性证明。',
    badgeClass: 'bg-emerald-50 text-emerald-800 border-emerald-300',
  },
  'verified-assuming': {
    label: 'Verified, assuming',
    zhLabel: '带假设证明通过',
    description: '在域窄化、Provider 过近似或平台契约假设条件下成立。',
    badgeClass: 'bg-sky-50 text-sky-800 border-sky-300',
  },
  'verified-not-replayed': {
    label: 'Verified, not replayed',
    zhLabel: '符号可满足（未重放）',
    description: '数学域求解 SAT，但所需轨迹超重放预算未能完成原生重放。',
    badgeClass: 'bg-orange-50 text-orange-800 border-orange-300',
  },
  'holds-only-for-these-spellings': {
    label: 'Holds only for these spellings',
    zhLabel: '仅对当前拼写成立',
    description: '策略含字符串字面量约束，仅对字面拼写等价成立。',
    badgeClass: 'bg-indigo-50 text-indigo-800 border-indigo-300',
  },
  'not-verified': {
    label: 'Not verified',
    zhLabel: '存在已验真反例',
    description: '已生成并通过原生 Dogwood Authorizer 重放验证的越权反例。',
    badgeClass: 'bg-rose-50 text-rose-800 border-rose-300',
  },
  inconclusive: {
    label: 'Inconclusive',
    zhLabel: '有界未决（不可视为通过）',
    description: '有界展开、求解超时、受限物理历史或保守抽象导致未决，严禁视为通过门禁。',
    badgeClass: 'bg-amber-100 text-amber-950 border-amber-400 font-semibold',
  },
};
