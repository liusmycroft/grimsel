import { describe, expect, it } from 'vitest';
import { MockGrimselBackend } from '../mock/mockBackend';
import { aggregateEnvOutcomesVerdict, resolveWitnessOldNewVerdicts } from '../lib/format';
import type { ComparisonReport, ValidateReport } from '../types/api';

describe('MockGrimselBackend stateful behavior & wire parity', () => {
  it('supports quarantine, risk reset ({ agent_id, reset }), dynamic tokens, CAS 409 conflict, and rollback', () => {
    const backend = new MockGrimselBackend();

    const groups = backend.listGroups();
    expect(groups[0].egress_budget_max_bytes).toBeGreaterThan(0);
    expect(groups.some((g) => g.egress_budget_max_bytes === null)).toBe(true);

    // Agent quarantine & reset
    const q = backend.quarantineAgent('oh-agent-alpha-01', 'exfil detected');
    expect(q.quarantined).toBe(true);
    expect(q.risk).toBe(3);

    const r = backend.resetAgentRisk('oh-agent-alpha-01');
    expect(r).toEqual({ agent_id: 'oh-agent-alpha-01', reset: true });

    // Token lifecycle with ambient=false and 3 statuses
    const existingTokens = backend.listTokens();
    expect(existingTokens.some((t) => t.status === 'expired')).toBe(true);
    expect(existingTokens.some((t) => t.expires_at_ns === null)).toBe(true);

    const created = backend.createToken({
      agent_id: 'svc-test',
      group_id: 'prod-release',
      ambient: false,
      ttl_secs: null,
      note: 'unit-test',
    });
    expect(created.token.startsWith('dwt_')).toBe(true);
    expect(created.ambient).toBe(false);
    expect(created.expires_at_ns).toBeNull();
    backend.revokeToken(created.token_id);
    const listed = backend.listTokens().find((t) => t.token_id === created.token_id);
    expect(listed?.status).toBe('revoked');

    // Policy CAS conflict & publish & rollback
    const cur = backend.getPolicies();
    expect(() =>
      backend.putPolicies({ source: cur.source, expected_generation: cur.generation - 1 }),
    ).toThrow(/Expected generation/);

    const updated = backend.putPolicies({
      source: cur.source + '\n// audit update\n',
      expected_generation: cur.generation,
      author: 'tester',
      comment: 'bump gen',
    });
    expect(updated.generation).toBe(cur.generation + 1);

    const rolled = backend.rollbackPolicies({
      target_generation: cur.generation,
      expected_generation: updated.generation,
      author: 'rollback-admin',
    });
    expect(rolled.restored_from).toBe(cur.generation);
    expect(rolled.generation).toBe(updated.generation + 1);
  });

  it('detects unconditional shell:spawn with accurate SourceSpan and real lhs/rhs PascalCase TraceWitness', async () => {
    const backend = new MockGrimselBackend();
    const base = backend.getPolicies().source;
    const unsafe = `${base}\n@id("unsafe_spawn")\npermit (principal, action == Box::Action::"shell:spawn", resource);\n`;

    const valSub = backend.submitAnalyzerJob({ kind: 'validate', policy: unsafe });
    const cmpSub = backend.submitAnalyzerJob({
      kind: 'check_no_new_access',
      policy: unsafe,
      existing_policy: base,
      options: { update_mode: 'live', switch_at: 1 },
    });

    const waitDone = <T,>(jobId: string) =>
      new Promise<T>((resolve, reject) => {
        const ac = new AbortController();
        backend.subscribeJobStream(
          jobId,
          (evt) => {
            if (evt.event === 'done') {
              ac.abort();
              if (evt.data.status === 'succeeded') resolve(evt.data.result as T);
              else reject(new Error(evt.data.status));
            }
          },
          ac.signal,
        );
      });

    const [valReport, cmpReport] = await Promise.all([
      waitDone<ValidateReport>(valSub.job_id),
      waitDone<ComparisonReport>(cmpSub.job_id),
    ]);

    const bypass = valReport.findings.find(
      (f) => f.kind === 'UnconditionalPermitBypassingTemporalGuard',
    );
    expect(bypass).toBeDefined();
    expect(bypass?.severity).toBe('high');
    expect(bypass?.span?.start_line).toBeGreaterThan(100);

    // ComparisonReport omits synthetic top-level verdict; aggregation computes not-verified across all envs
    expect(cmpReport.verdict).toBeUndefined();
    expect(aggregateEnvOutcomesVerdict(cmpReport.env_outcomes, cmpReport.verdict)).toBe(
      'not-verified',
    );
    const ce = cmpReport.env_outcomes.find((e) => e.outcome.status === 'counterexample');
    expect(ce).toBeDefined();
    if (ce?.outcome.status === 'counterexample') {
      const { existingVerdict, candidateVerdict } = resolveWitnessOldNewVerdicts(
        ce.outcome.witness.verdicts,
      );
      expect(existingVerdict?.label).toBe('rhs');
      expect(existingVerdict?.decision).toBe('Deny');
      expect(existingVerdict?.determining_rules).toBeUndefined();
      expect(candidateVerdict?.label).toBe('lhs');
      expect(candidateVerdict?.decision).toBe('Allow');
    }
  });

  it('supports cancelling a running analyzer job and updating finding lifecycle', () => {
    const backend = new MockGrimselBackend();
    const submitted = backend.submitAnalyzerJob({
      kind: 'analyze',
      policy: backend.getPolicies().source,
    });
    const cancelled = backend.cancelAnalyzerJob(submitted.job_id);
    expect(cancelled.status).toBe('cancelled');
    expect(backend.getAnalyzerJob(submitted.job_id).status).toBe('cancelled');

    const active = backend.listFindings({ status: 'active' });
    expect(active.length).toBeGreaterThan(0);
    const firstHash = active[0].finding_hash;
    const patched = backend.patchFinding(firstHash, {
      status: 'suppressed',
      reason: 'mitigated by gateway budget',
      operator: 'alice',
    });
    expect(patched.status).toBe('suppressed');
    expect(
      backend.listFindings({ status: 'suppressed' }).some((f) => f.finding_hash === firstHash),
    ).toBe(true);
  });
});
