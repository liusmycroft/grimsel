import { GREENLIGHT_META, normalizeDecision } from '../../lib/format';
import type { FindingLifecycleStatus, GreenlightVerdict, Severity } from '../../types/api';

export function GreenlightBadge({
  verdict,
  showZh = true,
}: {
  verdict: GreenlightVerdict;
  showZh?: boolean;
}) {
  const meta = GREENLIGHT_META[verdict];
  return (
    <span
      title={meta.description}
      data-verdict={verdict}
      className={`inline-flex items-center gap-1.5 rounded border px-2 py-0.5 text-xs ${meta.badgeClass}`}
    >
      <span
        className={`h-1.5 w-1.5 rounded-full ${
          verdict === 'verified'
            ? 'bg-emerald-600'
            : verdict === 'verified-assuming'
              ? 'bg-sky-600'
              : verdict === 'holds-only-for-these-spellings'
                ? 'bg-indigo-600'
                : verdict === 'verified-not-replayed'
                  ? 'bg-orange-600'
                  : verdict === 'not-verified'
                    ? 'bg-rose-600'
                    : 'bg-amber-600'
        }`}
      />
      <span className="font-mono">{meta.label}</span>
      {showZh && <span className="opacity-85">· {meta.zhLabel}</span>}
    </span>
  );
}

export function SeverityBadge({ severity }: { severity: Severity }) {
  const cls =
    severity === 'high'
      ? 'bg-rose-50 text-rose-800 border-rose-300 font-semibold'
      : severity === 'medium'
        ? 'bg-amber-50 text-amber-800 border-amber-300 font-medium'
        : 'bg-slate-100 text-slate-700 border-slate-300';
  return (
    <span className={`inline-flex items-center rounded border px-1.5 py-0.5 text-[11px] uppercase ${cls}`}>
      {severity}
    </span>
  );
}

export function DecisionBadge({ decision }: { decision: string }) {
  const normalized = normalizeDecision(decision);
  return normalized === 'deny' ? (
    <span className="inline-flex items-center rounded border border-rose-300 bg-rose-50 px-2 py-0.5 text-xs font-semibold uppercase text-rose-800">
      DENY
    </span>
  ) : (
    <span className="inline-flex items-center rounded border border-emerald-300 bg-emerald-50 px-2 py-0.5 text-xs font-medium uppercase text-emerald-800">
      ALLOW
    </span>
  );
}

export function FindingStatusBadge({ status }: { status: FindingLifecycleStatus }) {
  const map: Record<FindingLifecycleStatus, { label: string; cls: string }> = {
    active: { label: 'Active', cls: 'bg-rose-50 text-rose-700 border-rose-200' },
    archived: { label: 'Archived', cls: 'bg-slate-100 text-slate-600 border-slate-200' },
    suppressed: { label: 'Suppressed', cls: 'bg-amber-50 text-amber-800 border-amber-200' },
  };
  const cfg = map[status];
  return (
    <span className={`inline-flex items-center rounded border px-1.5 py-0.5 text-[11px] font-medium ${cfg.cls}`}>
      {cfg.label}
    </span>
  );
}

export function RiskBadge({ risk, quarantined }: { risk: number; quarantined: boolean }) {
  if (quarantined) {
    return (
      <span className="inline-flex items-center rounded border border-rose-400 bg-rose-100 px-2 py-0.5 text-xs font-semibold text-rose-900">
        已隔离 (R{risk})
      </span>
    );
  }
  const cls =
    risk >= 2
      ? 'border-rose-300 bg-rose-50 text-rose-800'
      : risk === 1
        ? 'border-amber-300 bg-amber-50 text-amber-800'
        : 'border-emerald-200 bg-emerald-50 text-emerald-700';
  return (
    <span className={`inline-flex items-center rounded border px-2 py-0.5 text-xs font-mono ${cls}`}>
      Risk {risk}
    </span>
  );
}
