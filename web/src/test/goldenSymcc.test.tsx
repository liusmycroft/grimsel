import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type * as Monaco from 'monaco-editor';
import {
  aggregateEnvOutcomesVerdict,
  deriveGreenlightVerdict,
  deriveScopeVerdict,
  resolveWitnessOldNewVerdicts,
} from '../lib/format';
import { findingsToMonacoMarkers } from '../lib/monacoDogwood';
import { TraceWitnessTimeline, NoNewAccessView } from '../components/panel2/NoNewAccessView';
import { PerimeterDefectsView } from '../components/panel2/PerimeterDefectsView';
import { GrimselApiClient } from '../lib/apiClient';
import { MockGrimselBackend } from '../mock/mockBackend';
import type {
  CheckOutcome,
  DefectFinding,
  EnvComparisonOutcome,
  HealthChecksReport,
  PerimeterReport,
  TraceWitness,
} from '../types/api';

describe('grimsel-symcc & grimsel-analyzer Golden Wire Fixtures', () => {
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it('renders real TraceWitness with omitted determining_rules/errors, PascalCase Allow/Deny, and lhs=new / rhs=old', () => {
    // Exact wire shape serialized by Rust `grimsel_symcc::verifier::check_implies(&new, &existing)`
    const goldenWitness: TraceWitness = {
      status: { kind: 'verified-replay' },
      schedule: { kind: 'live-update', switch_at: 1 },
      events: [
        {
          index: 0,
          timestamp: 1000,
          action: 'shell:spawn',
          kind: 'request',
          principal: 'Box::Agent::"a1"',
          resource: 'Box::Group::"g1"',
          logged: { cmd: 'id' },
          request_context: {},
        },
      ],
      verdicts: [
        {
          label: 'lhs',
          ingested_mask: [true],
          decision: 'Allow',
          determining_rules: ['uncond_spawn'],
        },
        {
          label: 'rhs',
          ingested_mask: [true],
          decision: 'Deny',
          // determining_rules and errors intentionally omitted (Rust skip_serializing_if = "Vec::is_empty")
        },
      ],
    };

    const resolved = resolveWitnessOldNewVerdicts(goldenWitness.verdicts);
    expect(resolved.existingVerdict?.label).toBe('rhs');
    expect(resolved.existingVerdict?.decision).toBe('Deny');
    expect(resolved.candidateVerdict?.label).toBe('lhs');
    expect(resolved.candidateVerdict?.decision).toBe('Allow');

    render(<TraceWitnessTimeline witness={goldenWitness} />);
    const oldBox = screen.getByTestId('witness-old-verdict');
    const newBox = screen.getByTestId('witness-new-verdict');
    expect(oldBox).toHaveTextContent('旧策略 (rhs)');
    expect(oldBox).toHaveTextContent('DENY');
    expect(oldBox).toHaveTextContent('default-deny');
    expect(newBox).toHaveTextContent('新策略 (lhs)');
    expect(newBox).toHaveTextContent('ALLOW');
    expect(newBox).toHaveTextContent('uncond_spawn');
  });

  it('maps real ProofScope / CheckOutcome variants strictly per classifier.rs map_to_greenlight_verdict', () => {
    // 1. Tier3BoundedK externally tagged Rust enum object -> Inconclusive
    expect(
      deriveGreenlightVerdict({
        status: 'proved',
        scope: { domain: 'typed-image-domain', tier_used: { 'tier3-bounded-k': 8 } },
      }),
    ).toBe('inconclusive');

    // 2. BoundCertificate::BoundedFallback -> Inconclusive
    expect(
      deriveGreenlightVerdict({
        status: 'proved',
        scope: {
          domain: 'typed-image-domain',
          tier_used: 'tier2-exact-decidable',
          bound_certificate: { kind: 'bounded-fallback', max_history_k: 8 },
        },
      }),
    ).toBe('inconclusive');

    // 3. Restricted max_phys_history (< DEFAULT_MAX_PHYS_HISTORY) -> Inconclusive
    expect(
      deriveGreenlightVerdict({
        status: 'proved',
        scope: {
          domain: 'typed-image-domain',
          tier_used: 'tier2-exact-decidable',
          max_phys_history: 1024,
        },
      }),
    ).toBe('inconclusive');

    // 4. PlatformContract axiom enabled -> VerifiedAssuming
    expect(
      deriveGreenlightVerdict({
        status: 'proved',
        scope: {
          domain: 'typed-image-domain',
          tier_used: 'tier2-exact-decidable',
          platform_contract: { require_response_after_allowed_request: true },
        },
      }),
    ).toBe('verified-assuming');

    // 5. Universal query SymbolicSat -> Inconclusive (NOT verified-not-replayed!)
    const symSat: CheckOutcome = {
      status: 'symbolic-sat',
      scope: { domain: 'typed-image-domain', tier_used: 'tier2-exact-decidable' },
      required_len: 50000,
      reason: 'exceeds max_replay',
    };
    expect(deriveGreenlightVerdict(symSat)).toBe('inconclusive');
    expect(deriveGreenlightVerdict(symSat, undefined, { isExistential: true })).toBe(
      'verified-not-replayed',
    );

    // 6. Multi-env aggregation takes worst-case severity (not env_outcomes[0]!)
    const envs: EnvComparisonOutcome[] = [
      {
        env: { principal: 'Box::Agent', action: 'fs:read', resource: 'Box::Group' },
        outcome: { status: 'proved', scope: { tier_used: 'tier0-zero-history' } },
      },
      {
        env: { principal: 'Box::Agent', action: 'shell:spawn', resource: 'Box::Group' },
        outcome: {
          status: 'proved',
          scope: { tier_used: { 'tier3-bounded-k': 4 } },
        },
      },
    ];
    expect(aggregateEnvOutcomesVerdict(envs)).toBe('inconclusive');

    // 7. deriveScopeVerdict for Perimeter dimension_scopes
    expect(
      deriveScopeVerdict({
        tier_used: 'tier2-exact-decidable',
        provider_tier: 'contract-over-approx',
      }),
    ).toBe('verified-assuming');
  });

  it('converts DefectFinding SourceSpans to Monaco error/warning/info markers accurately', () => {
    const fakeMonaco = {
      MarkerSeverity: { Error: 8, Warning: 4, Info: 2 },
    } as unknown as typeof Monaco;

    const findings: DefectFinding[] = [
      {
        kind: 'UnconditionalPermitBypassingTemporalGuard',
        severity: 'high',
        policy_id: 'unsafe_spawn',
        message: 'bypasses guard',
        span: {
          start_byte: 100,
          end_byte: 150,
          start_line: 18,
          start_col: 1,
          end_line: 19,
          end_col: 62,
        },
      },
      {
        kind: 'ShadowedForbid',
        severity: 'medium',
        message: 'shadowed',
        span: {
          start_byte: 10,
          end_byte: 20,
          start_line: 4,
          start_col: 1,
          end_line: 4,
          end_col: 11,
        },
      },
      {
        kind: 'RedundantTemporalGuard',
        severity: 'info',
        message: 'no span skipped',
        span: null,
      },
    ];

    const markers = findingsToMonacoMarkers(fakeMonaco, findings);
    expect(markers).toHaveLength(2);
    expect(markers[0]).toMatchObject({
      severity: 8,
      startLineNumber: 18,
      startColumn: 1,
      endLineNumber: 19,
      endColumn: 62,
      code: 'UnconditionalPermitBypassingTemporalGuard',
    });
    expect(markers[1].severity).toBe(4);
  });

  it('renders HealthChecksReport with direct CheckOutcome payloads and accurate inverted semantics', async () => {
    const mock = new MockGrimselBackend();
    const client = new GrimselApiClient(
      {
        dboxBaseUrl: '/api/dbox',
        analyzerBaseUrl: '/api/analyzer',
        adminToken: '',
        analyzerApiToken: '',
        useMock: true,
        analyzerFallbackMock: false,
      },
      mock,
    );

    const directHealth: HealthChecksReport = {
      never_errors: {
        status: 'proved',
        scope: { domain: 'typed-image-domain', tier_used: 'tier2-exact-decidable' },
      },
      always_allows: {
        status: 'counterexample',
        witness: {
          status: { kind: 'verified-replay' },
          schedule: { kind: 'cold-start' },
          events: [
            {
              index: 0,
              timestamp: 100,
              action: 'fs:read',
              kind: 'request',
              logged: {},
              request_context: {},
            },
          ],
          verdicts: [{ label: 'policy', ingested_mask: [true], decision: 'Deny' }],
        },
      },
      always_denies: {
        status: 'proved',
        scope: { domain: 'typed-image-domain', tier_used: 'tier2-exact-decidable' },
      },
    };

    vi.spyOn(client, 'submitAnalyzerJob').mockResolvedValue({
      job_id: 'job_hc_1',
      status: 'queued',
      created_at_ns: 1,
    });
    vi.spyOn(client, 'subscribeJobStream').mockImplementation((_id, cbs) => {
      cbs.onDone({
        job_id: 'job_hc_1',
        status: 'succeeded',
        result: directHealth,
      });
    });

    render(
      <NoNewAccessView
        client={client}
        baselineSource="permit(principal, action, resource);"
        candidateSource="permit(principal, action, resource);"
      />,
    );

    fireEvent.change(screen.getByLabelText('门禁类型'), { target: { value: 'health_checks' } });
    fireEvent.click(screen.getByRole('button', { name: /执行形式化门禁验证/ }));

    await waitFor(() => {
      expect(screen.getByText('健康：已证明求值永不报错')).toBeInTheDocument();
      // always_allows Counterexample means healthy (not always allowing)
      expect(screen.getByText('健康：非恒放行（存在正常拒绝边界）')).toBeInTheDocument();
      // always_denies Proved means unhealthy dead policy set!
      expect(screen.getByText('告警：策略恒为拒绝，全部规则不可达')).toBeInTheDocument();
    });
  });

  it('marks 4D perimeter dimension with Tier3BoundedK dimension_scope as Inconclusive (never green pass)', async () => {
    const mock = new MockGrimselBackend();
    const client = new GrimselApiClient(
      {
        dboxBaseUrl: '/api/dbox',
        analyzerBaseUrl: '/api/analyzer',
        adminToken: '',
        analyzerApiToken: '',
        useMock: true,
        analyzerFallbackMock: false,
      },
      mock,
    );

    const boundedPerimeter: PerimeterReport = {
      clean: false,
      violations: [],
      dimension_scopes: {
        identity: { domain: 'typed-image-domain', tier_used: 'tier2-exact-decidable' },
        resource: { domain: 'typed-image-domain', tier_used: 'tier0-zero-history' },
        network: {
          domain: 'typed-image-domain',
          tier_used: { 'tier3-bounded-k': 8 },
          bound_certificate: { kind: 'bounded-fallback', max_history_k: 8 },
        },
        flow: { domain: 'typed-image-domain', tier_used: 'tier2-exact-decidable' },
      },
      warnings: ['有界证明告警：数据周界维度 `network` 处于 Tier3BoundedK(8) 有界检验作用域'],
    };

    let callCount = 0;
    vi.spyOn(client, 'submitAnalyzerJob').mockImplementation(async () => ({
      job_id: `job_p_${++callCount}`,
      status: 'queued',
      created_at_ns: 1,
    }));
    vi.spyOn(client, 'subscribeJobStream').mockImplementation((jobId, cbs) => {
      if (jobId === 'job_p_1') {
        cbs.onDone({ job_id: jobId, status: 'succeeded', result: { clean: true, findings: [] } });
      } else {
        cbs.onDone({ job_id: jobId, status: 'succeeded', result: boundedPerimeter });
      }
    });

    render(
      <PerimeterDefectsView
        client={client}
        policySource="permit(principal, action, resource);"
        policyTarget="draft"
        onLocateSourceSpan={() => {}}
      />,
    );

    await waitFor(() => {
      expect(screen.getByLabelText('选择 4D 预设')).toHaveValue('grimsel-standard');
    });

    fireEvent.click(screen.getByRole('button', { name: /运行 4D 边界/ }));

    await waitFor(() => {
      expect(screen.getByText(/4D 数据边界作用域与证明告警/)).toBeInTheDocument();
      expect(screen.getByText('Inconclusive')).toBeInTheDocument();
      // Only 3 unbounded dimensions show green "通过"; network shows Inconclusive!
      expect(screen.getAllByText('通过')).toHaveLength(3);
    });
  });
});
