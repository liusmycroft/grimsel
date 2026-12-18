import { useState } from 'react';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { AccessGovernanceView } from '../components/panel1/AccessGovernanceView';
import { AgentsView } from '../components/panel1/AgentsView';
import {
  AuditStreamView,
  mergeCompletionRecords,
  shouldAcceptCompletionUpdate,
} from '../components/panel1/AuditStreamView';
import {
  PolicyWorkbench,
  type BoundStaticAnalysis,
} from '../components/panel1/PolicyWorkbench';
import { NoNewAccessView, extractHealthOutcomes } from '../components/panel2/NoNewAccessView';
import { decodeListEnvelope, GrimselApiClient } from '../lib/apiClient';
import { DOGWOOD_COMPLETION_ITEMS, DOGWOOD_MONARCH_BUILTINS } from '../lib/monacoDogwood';
import { MockGrimselBackend } from '../mock/mockBackend';
import type {
  AgentAsset,
  AnalyzerJobOptions,
  AnalyzerJobStatus,
  ComparisonReport,
  CompletionsResponse,
  FileCompletionRecord,
  FileReviewStatus,
  HealthChecksReport,
  PerimeterReport,
  RegistryConsistencyConfig,
  SubmitAnalyzerJobRequest,
  TraceWitness,
  TransitionGuardConfig,
  ValidateReport,
} from '../types/api';

function makeWitness(decision: 'Allow' | 'Deny', action = 'fs:read'): TraceWitness {
  return {
    status: { kind: 'verified-replay' },
    schedule: { kind: 'cold-start' },
    events: [
      {
        index: 0,
        timestamp: 1734160000,
        action,
        kind: 'request',
        principal: 'Box::Agent::"agent-1"',
        resource: 'Box::Resource::"ws-1"',
        logged: { path: '/etc/shadow' },
        request_context: { input: { path: '/etc/shadow' } },
      },
    ],
    verdicts: [{ label: 'policy', ingested_mask: [true], decision }],
  };
}

function makeMockClient(mock = new MockGrimselBackend()): {
  mock: MockGrimselBackend;
  client: GrimselApiClient;
} {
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
  return { mock, client };
}

describe('Web Console Contract & State Regression Tests', () => {
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });

  it('unwraps live { outcome, verdict } health_checks accurately without inverting always_allows / always_denies or hiding never_errors counterexamples', async () => {
    // 1. Live healthy response from grimsel-analyzer-service
    const liveHealthyReport: HealthChecksReport = {
      never_errors: {
        outcome: {
          status: 'proved',
          scope: { domain: 'typed-image-domain', tier_used: 'tier2-exact-decidable' },
        },
        verdict: 'verified',
      },
      always_allows: {
        outcome: {
          status: 'counterexample',
          witness: makeWitness('Deny', 'fs:read'),
        },
        verdict: 'not-verified',
      },
      always_denies: {
        outcome: {
          status: 'counterexample',
          witness: makeWitness('Allow', 'fs:read'),
        },
        verdict: 'not-verified',
      },
    };

    const unwrappedAllow = extractHealthOutcomes(liveHealthyReport.always_allows);
    expect(unwrappedAllow.outcomes).toHaveLength(1);
    expect(unwrappedAllow.outcomes[0].outcome.status).toBe('counterexample');
    expect(unwrappedAllow.explicitVerdict).toBe('not-verified');

    const { client } = makeMockClient();
    vi.spyOn(client, 'submitAnalyzerJob').mockResolvedValueOnce({
      job_id: 'job-health-live-ok',
      status: 'queued',
      created_at_ns: Date.now() * 1_000_000,
    });
    vi.spyOn(client, 'subscribeJobStream').mockImplementationOnce((_jobId, cbs) => {
      cbs.onDone({
        job_id: 'job-health-live-ok',
        kind: 'health_checks',
        status: 'succeeded',
        result: liveHealthyReport,
      } as AnalyzerJobStatus);
    });

    const { unmount } = render(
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
      expect(screen.getByText('健康：非恒放行（存在正常拒绝边界）')).toBeInTheDocument();
      expect(screen.getByText('健康：非恒拒绝（存在正常放行路径）')).toBeInTheDocument();
    });
    expect(screen.queryByText(/高危告警：策略恒为放行/)).not.toBeInTheDocument();
    expect(screen.queryByText(/告警：策略恒为拒绝/)).not.toBeInTheDocument();
    unmount();

    // 2. Live broken never_errors counterexample + degenerate always_allows proved -> RED with TraceWitnessTimeline
    const liveBrokenReport: HealthChecksReport = {
      never_errors: {
        outcome: {
          status: 'counterexample',
          witness: makeWitness('Deny', 'http:request'),
        },
        verdict: 'not-verified',
      },
      always_allows: {
        outcome: {
          status: 'proved',
          scope: { domain: 'typed-image-domain', tier_used: 'tier2-exact-decidable' },
        },
        verdict: 'verified',
      },
      always_denies: {
        outcome: {
          status: 'counterexample',
          witness: makeWitness('Allow', 'fs:read'),
        },
        verdict: 'not-verified',
      },
    };

    const { client: client2 } = makeMockClient();
    vi.spyOn(client2, 'submitAnalyzerJob').mockResolvedValueOnce({
      job_id: 'job-health-live-err',
      status: 'queued',
      created_at_ns: Date.now() * 1_000_000,
    });
    vi.spyOn(client2, 'subscribeJobStream').mockImplementationOnce((_jobId, cbs) => {
      cbs.onDone({
        job_id: 'job-health-live-err',
        kind: 'health_checks',
        status: 'succeeded',
        result: liveBrokenReport,
      } as AnalyzerJobStatus);
    });

    render(
      <NoNewAccessView
        client={client2}
        baselineSource="permit(principal, action, resource);"
        candidateSource="permit(principal, action, resource);"
      />,
    );

    fireEvent.change(screen.getByLabelText('门禁类型'), { target: { value: 'health_checks' } });
    fireEvent.click(screen.getByRole('button', { name: /执行形式化门禁验证/ }));

    await waitFor(() => {
      expect(screen.getByText('异常：存在导致求值错误的反例请求')).toBeInTheDocument();
      expect(screen.getByText('高危告警：策略恒为放行，缺少拒绝约束')).toBeInTheDocument();
      expect(screen.getByText('健康：非恒拒绝（存在正常放行路径）')).toBeInTheDocument();
    });
    expect(screen.getAllByText('TraceWitness 攻击路径时间线').length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText(/http:request::request/).length).toBeGreaterThanOrEqual(1);
  });

  it('emits { outcome, verdict } health_checks from MockGrimselBackend matching live wire format', async () => {
    const mock = new MockGrimselBackend();
    const submitted = mock.submitAnalyzerJob({
      kind: 'health_checks',
      policy: 'permit(principal, action, resource);',
    });
    await new Promise((r) => setTimeout(r, 550));
    const st = mock.getAnalyzerJob(submitted.job_id);
    expect(st.status).toBe('succeeded');
    const report = st.result as Record<string, Record<string, unknown>>;
    expect(report.never_errors).toHaveProperty('outcome');
    expect(report.never_errors).toHaveProperty('verdict', 'verified');
    expect(report.always_allows).toHaveProperty('outcome');
    expect(report.always_allows).toHaveProperty('verdict', 'not-verified');
    expect(report.always_denies).toHaveProperty('outcome');
    expect(report.always_denies).toHaveProperty('verdict', 'not-verified');
  });

  it('disables LiveUpdate for cold-only check_disjoint and surfaces job.warnings & job.gate_passed', async () => {
    const { client } = makeMockClient();
    const submitSpy = vi.spyOn(client, 'submitAnalyzerJob').mockResolvedValueOnce({
      job_id: 'job-disjoint-1',
      status: 'queued',
      created_at_ns: Date.now() * 1_000_000,
    });
    vi.spyOn(client, 'subscribeJobStream').mockImplementationOnce((_jobId, cbs) => {
      const cmp: ComparisonReport = {
        kind: 'disjoint',
        passed: true,
        inconclusive: false,
        verdict: 'verified',
        env_outcomes: [
          {
            env: {
              principal: 'Box::Agent',
              action: 'Box::Action::"shell:spawn"',
              resource: 'Box::Resource',
            },
            outcome: {
              status: 'proved',
              scope: { domain: 'typed-image-domain', tier_used: 'tier2-exact-decidable' },
            },
          },
        ],
      };
      cbs.onDone({
        job_id: 'job-disjoint-1',
        kind: 'check_disjoint',
        status: 'succeeded',
        gate_passed: true,
        effective_schedule: 'cold',
        warnings: ['check_disjoint normalized to cold-start schedule'],
        result: cmp,
      } as AnalyzerJobStatus);
    });

    render(
      <NoNewAccessView
        client={client}
        baselineSource="permit(principal, action, resource);"
        candidateSource="permit(principal, action, resource);"
      />,
    );

    fireEvent.change(screen.getByLabelText('门禁类型'), { target: { value: 'check_disjoint' } });
    const liveBtn = screen.getByRole('button', { name: /LiveUpdate/ });
    expect(liveBtn).toBeDisabled();

    fireEvent.click(screen.getByRole('button', { name: /执行形式化门禁验证/ }));

    await waitFor(() => {
      expect(screen.getByTestId('analyzer-job-warnings')).toHaveTextContent(
        'check_disjoint normalized to cold-start schedule',
      );
      expect(screen.getByTestId('analyzer-gate-passed')).toHaveTextContent('gate_passed=true');
    });
    expect(submitSpy).toHaveBeenCalledWith(
      expect.objectContaining({
        kind: 'check_disjoint',
        options: expect.objectContaining({ update_mode: 'cold' }),
      }),
    );
  });

  it('transitions PolicyWorkbench badge to stale_or_failed on first staticError and guards dirty document switches', async () => {
    const { mock, client } = makeMockClient();
    const live = mock.getPolicies();
    vi.spyOn(client, 'submitAnalyzerJob').mockRejectedValueOnce(new Error('analyzer offline'));

    render(
      <PolicyWorkbench
        client={client}
        livePolicy={live}
        draftSource={live.source}
        onDraftChange={() => {}}
        onPolicyUpdated={async () => {}}
        boundAnalysis={null}
        onAnalysisComplete={() => {}}
        jumpTarget={null}
        onJumpToSpan={() => {}}
        onOpenPanel2WithDraft={() => {}}
      />,
    );

    const nav = await screen.findByLabelText('分层策略文档导航');
    expect(screen.getByTestId('policy-verification-status')).toHaveAttribute(
      'data-verification-state',
      'unverified',
    );

    // First static check fails when boundAnalysis is still null -> MUST show stale_or_failed
    fireEvent.click(screen.getByRole('button', { name: /静态风险检查/ }));
    await waitFor(() => {
      expect(screen.getByTestId('policy-verification-status')).toHaveAttribute(
        'data-verification-state',
        'stale_or_failed',
      );
      expect(screen.getByTestId('policy-verification-status')).toHaveTextContent('已过期或未通过');
    });

    // Make unsaved edit in current document
    const editor = screen.getByLabelText('Dogwood Policy Editor') as HTMLTextAreaElement;
    const editedValue = `${editor.value}\n// unsaved local change`;
    fireEvent.change(editor, { target: { value: editedValue } });

    // Attempt switching to another document -> confirmation modal opens and preserves edit on cancel
    fireEvent.click(within(nav).getByText('role-redactor'));
    const confirmModal = await screen.findByRole('dialog', { name: /存在未保存的文档修改/ });
    fireEvent.click(within(confirmModal).getByRole('button', { name: '继续编辑' }));
    expect((screen.getByLabelText('Dogwood Policy Editor') as HTMLTextAreaElement).value).toBe(
      editedValue,
    );

    // Switch again and confirm discard -> loads role-redactor
    fireEvent.click(within(nav).getByText('role-redactor'));
    const confirmModal2 = await screen.findByRole('dialog', { name: /存在未保存的文档修改/ });
    fireEvent.click(within(confirmModal2).getByRole('button', { name: '丢弃修改并切换' }));
    await waitFor(() => {
      expect(
        (screen.getByLabelText('Dogwood Policy Editor') as HTMLTextAreaElement).value,
      ).not.toContain('// unsaved local change');
    });
  });

  it('preserves channel_name and max_enum_size on resource edits and provides Copy button on registry.toml preview', async () => {
    const { mock, client } = makeMockClient();
    const reg = mock.getRegistry();
    reg.registry.resources.push({
      id: 'typed-status-ch',
      enabled: true,
      description: 'Typed channel with max_enum_size',
      match: ['channel:task_status'],
      tags: ['res:status-channel'],
      channel_name: 'task_status',
      max_enum_size: 4,
      max_bits: 6,
    });
    vi.spyOn(client, 'getRegistry').mockResolvedValue(reg);
    const upsertSpy = vi.spyOn(client, 'upsertRegistryResource').mockResolvedValue({
      generation: reg.generation + 1,
      model_hash: 'sha256:newmodel',
      registry_hash: 'sha256:newreg',
      policy_hash: 'sha256:pol',
      registry: reg.registry,
      warnings: [],
    });

    render(<AccessGovernanceView client={client} />);

    fireEvent.click(screen.getByRole('button', { name: /资源 Resources/ }));
    await waitFor(() => {
      expect(screen.getByText('typed-status-ch')).toBeInTheDocument();
    });

    const card = screen.getByTestId('resource-card-typed-status-ch');
    fireEvent.click(within(card).getByRole('button', { name: /编辑/ }));
    const dialog = await screen.findByRole('dialog', { name: /编辑注册表资源：typed-status-ch/ });
    fireEvent.change(within(dialog).getByLabelText(/用途说明/), {
      target: { value: 'Updated channel description' },
    });
    fireEvent.click(within(dialog).getByRole('button', { name: '保存资源' }));

    await waitFor(() => {
      expect(upsertSpy).toHaveBeenCalledWith(
        'typed-status-ch',
        expect.objectContaining({
          channel_name: 'task_status',
          max_enum_size: 4,
          max_bits: 6,
          description: 'Updated channel description',
        }),
      );
    });

    // Open registry.toml preview drawer and confirm Copy button is rendered
    fireEvent.click(screen.getByRole('button', { name: /registry\.toml/ }));
    const tomlDrawer = await screen.findByRole('dialog', { name: /权威 registry\.toml 导出预览/ });
    expect(within(tomlDrawer).getByRole('button', { name: /复制 registry\.toml/ })).toBeInTheDocument();
  });

  it('eagerly loads Outbox attention count before tab switch, hides vnull, disables invalid completion transitions, and passes since_seq', async () => {
    const { mock, client } = makeMockClient();
    const supersededComp: FileCompletionRecord = {
      completion_id: 901,
      request_id: 'req-sup-1',
      workspace_id: 'team-dev',
      producer_id: 'oh-agent-alpha-01',
      object_ref: 'inode:1:901:1',
      object_version: 2,
      path: '/workspace/outbox/old.md',
      content_sha256: 'a'.repeat(64),
      effective_conf: ['secret:env:prod'],
      effective_integ: [],
      effective_conf_classes: ['secret:env'],
      effective_integ_classes: [],
      review_status: 'Superseded',
      model_hash: 'sha256:m1',
      created_at_ns: Date.now() * 1_000_000,
      updated_at_ns: Date.now() * 1_000_000,
      updated_seq: 11,
    };
    const approvedComp: FileCompletionRecord = {
      ...supersededComp,
      completion_id: 902,
      request_id: 'req-app-1',
      object_ref: 'inode:1:902:1',
      path: '/workspace/outbox/approved.md',
      review_status: 'Approved',
      updated_seq: 12,
    };
    const pendingComp: FileCompletionRecord = {
      ...supersededComp,
      completion_id: 903,
      request_id: 'req-pend-1',
      object_ref: 'inode:1:903:1',
      path: '/workspace/outbox/pending.md',
      review_status: 'Pending',
      updated_seq: 13,
    };
    const rejectedComp: FileCompletionRecord = {
      ...supersededComp,
      completion_id: 904,
      request_id: 'req-rej-1',
      object_ref: 'inode:1:904:1',
      path: '/workspace/outbox/rejected.md',
      review_status: 'Rejected',
      updated_seq: 14,
    };

    vi.spyOn(client, 'listCompletions').mockResolvedValue({
      completions: [supersededComp, approvedComp, pendingComp, rejectedComp],
      latest_completion_id: 904,
      latest_updated_seq: 14,
    });
    vi.spyOn(client, 'issueReleaseApproval').mockResolvedValue({
      release_approval: 'ra_null_ver_token',
      nonce: 'n-null-1',
      expires_at_ns: (Date.now() + 300_000) * 1_000_000,
      object_version: null,
    });

    render(<AuditStreamView client={client} />);

    // Outbox attention badge (Pending + Rejected = 2) appears BEFORE clicking Outbox tab
    await waitFor(() => {
      const outboxTabBtn = screen.getByRole('button', { name: /发件箱文件完成与审批/ });
      expect(outboxTabBtn).toHaveTextContent('2');
    });

    // Open a decision audit row and issue approval with object_version=null -> must NEVER show "vnull"
    const auditRows = await screen.findAllByText(/#\d+ ·/);
    fireEvent.click(auditRows[0]);
    const detailDrawer = await screen.findByRole('dialog');
    fireEvent.change(within(detailDrawer).getByPlaceholderText(/SHA-256/), {
      target: { value: 'b'.repeat(64) },
    });
    fireEvent.click(within(detailDrawer).getByRole('button', { name: '签发一次性审批单' }));
    await waitFor(() => {
      expect(within(detailDrawer).getByText('ra_null_ver_token')).toBeInTheDocument();
    });
    expect(detailDrawer.textContent).not.toContain('vnull');
    fireEvent.click(within(detailDrawer).getByRole('button', { name: /关闭抽屉|Close/i }));

    // Switch to Outbox tab and verify Superseded & Approved disable Rejected PATCH & Release Approval issuance
    fireEvent.click(screen.getByRole('button', { name: /发件箱文件完成与审批/ }));
    await waitFor(() => {
      expect(screen.getByText('/workspace/outbox/old.md')).toBeInTheDocument();
    });

    const supRow = screen.getByText('/workspace/outbox/old.md').closest('tr')!;
    fireEvent.click(within(supRow).getByRole('button', { name: /查看审批详情|签发一次性审批单/ }));
    const supDrawer = await screen.findByRole('dialog', { name: /发件箱对象审批与释放 #901/ });
    expect(within(supDrawer).queryByRole('button', { name: '标记为 Rejected' })).not.toBeInTheDocument();
    expect(
      within(supDrawer).getByRole('button', { name: '签发版本绑定一次性审批单' }),
    ).toBeDisabled();
    fireEvent.click(within(supDrawer).getByRole('button', { name: /关闭抽屉|Close/i }));

    const appRow = screen.getByText('/workspace/outbox/approved.md').closest('tr')!;
    fireEvent.click(within(appRow).getByRole('button', { name: /查看审批详情|签发一次性审批单/ }));
    const appDrawer = await screen.findByRole('dialog', { name: /发件箱对象审批与释放 #902/ });
    expect(within(appDrawer).queryByRole('button', { name: '标记为 Rejected' })).not.toBeInTheDocument();
    expect(
      within(appDrawer).getByRole('button', { name: '签发版本绑定一次性审批单' }),
    ).toBeDisabled();

    // Verify apiClient passes since_seq cleanly on HTTP & SSE endpoints
    const fetchMock = vi.fn().mockResolvedValue(
      new Response(
        JSON.stringify({ completions: [], latest_completion_id: 0, latest_updated_seq: 42 }),
        { status: 200 },
      ),
    );
    vi.stubGlobal('fetch', fetchMock);
    const liveClient = new GrimselApiClient({
      dboxBaseUrl: '/api/dbox',
      analyzerBaseUrl: '/api/analyzer',
      adminToken: 'adm',
      analyzerApiToken: '',
      useMock: false,
      analyzerFallbackMock: false,
    });
    const listRes = await liveClient.listCompletions({ since_seq: 42, workspace_id: 'team-dev' });
    expect(listRes.latest_updated_seq).toBe(42);
    expect(fetchMock.mock.calls[0][0]).toContain('since_seq=42');

    // Keep reference to mock to satisfy lint
    expect(mock.getPolicies().generation).toBeGreaterThan(0);
  });

  it('renders ALL task_ttl close buttons in AgentsView and exposes new Dogwood builtins/completions', async () => {
    const { client } = makeMockClient();
    const multiTtlAgent: AgentAsset = {
      agent_id: 'multi-ttl-agent',
      group_id: 'team-dev',
      workspace_id: 'team-dev',
      instance_id: 'inst-1',
      mode: 'grimsel-box',
      status: 'online',
      last_seen_ns: Date.now() * 1_000_000,
      policy_generation: 12,
      taints: { conf: [], integ: [] },
      risk: 0,
      quarantined: true,
      restrictions: [
        { source: 'task_ttl', reason: 'expired', scope: 'task-alpha' },
        { source: 'task_ttl', reason: 'expired', scope: 'task-beta' },
      ],
      restrictions_present: true,
      deny_count: 1,
      roles: ['coder'],
    };

    vi.spyOn(client, 'listAgents').mockResolvedValue([multiTtlAgent]);
    render(<AgentsView client={client} onInspectAgentDenies={() => {}} />);

    await waitFor(() => {
      expect(screen.getByText('multi-ttl-agent')).toBeInTheDocument();
    });

    expect(screen.getByRole('button', { name: /关闭超期任务 \(task-alpha\)/ })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /关闭超期任务 \(task-beta\)/ })).toBeInTheDocument();

    // Monaco builtins & completion items
    expect(DOGWOOD_MONARCH_BUILTINS).toContain('from_integ_classes');
    expect(DOGWOOD_MONARCH_BUILTINS).toContain('removed_integ_classes');
    expect(DOGWOOD_MONARCH_BUILTINS).toContain('operation:review_status');
    expect(DOGWOOD_MONARCH_BUILTINS).toContain('clearance');
    const labels = DOGWOOD_COMPLETION_ITEMS.map((item) => item.label);
    expect(labels).toContain('context.dbox.transition.from_integ_classes');
    expect(labels).toContain('context.dbox.transition.removed_integ_classes');
    expect(labels).toContain('Box::Action::"operation:review_status"');
    expect(labels).toContain('context.dbox.delegation.clearance');
  });

  it('enforces validate.clean, perimeter gate_passed, zero warnings, and model_hash identity before granting verified status in PolicyWorkbench', async () => {
    function StatefulWorkbench({
      client,
      livePolicy,
    }: {
      client: GrimselApiClient;
      livePolicy: ReturnType<MockGrimselBackend['getPolicies']>;
    }) {
      const [draft, setDraft] = useState(livePolicy.source);
      const [bound, setBound] = useState<BoundStaticAnalysis | null>(null);
      return (
        <PolicyWorkbench
          client={client}
          livePolicy={livePolicy}
          draftSource={draft}
          onDraftChange={setDraft}
          onPolicyUpdated={async () => {}}
          boundAnalysis={bound}
          onAnalysisComplete={setBound}
          jumpTarget={null}
          onJumpToSpan={() => {}}
          onOpenPanel2WithDraft={() => {}}
        />
      );
    }

    const okComparison: ComparisonReport = {
      kind: 'implies',
      passed: true,
      inconclusive: false,
      verdict: 'no_new_access',
      env_outcomes: [
        {
          env: {
            principal: 'Box::Agent',
            action: 'Box::Action::"fs:read"',
            resource: 'Box::Resource',
          },
          outcome: {
            status: 'proved',
            scope: { domain: 'typed-image-domain', tier_used: 'tier2-exact-decidable' },
          },
        },
      ],
    };
    const okPerimeter: PerimeterReport = { clean: true, violations: [], warnings: [] };
    const okValidate: ValidateReport = { clean: true, findings: [], warnings: [] };

    const runScenario = async (envelopes: {
      validate: Partial<AnalyzerJobStatus<ValidateReport>>;
      compare: Partial<AnalyzerJobStatus<ComparisonReport>>;
      perimeter: Partial<AnalyzerJobStatus<PerimeterReport>>;
    }) => {
      cleanup();
      const { mock, client } = makeMockClient();
      const live = mock.getPolicies();
      const submittedReqs: SubmitAnalyzerJobRequest[] = [];
      let seq = 1;
      const jobMap = new Map<string, AnalyzerJobStatus>();

      vi.spyOn(client, 'submitAnalyzerJob').mockImplementation(async (req) => {
        submittedReqs.push(req);
        const id = `job-${req.kind}-${seq++}`;
        const base: AnalyzerJobStatus = {
          job_id: id,
          kind: req.kind,
          status: 'succeeded',
          model_hash: live.model_hash ?? null,
          warnings: [],
        };
        if (req.kind === 'validate') {
          jobMap.set(id, {
            ...base,
            gate_passed: null,
            result: okValidate,
            ...envelopes.validate,
          });
        } else if (req.kind === 'check_no_new_access') {
          jobMap.set(id, {
            ...base,
            gate_passed: true,
            result: okComparison,
            ...envelopes.compare,
          });
        } else if (req.kind === 'perimeter') {
          jobMap.set(id, {
            ...base,
            gate_passed: true,
            result: okPerimeter,
            ...envelopes.perimeter,
          });
        }
        return { job_id: id, status: 'queued', created_at_ns: Date.now() * 1_000_000 };
      });
      vi.spyOn(client, 'subscribeJobStream').mockImplementation((jobId, cbs) => {
        cbs.onDone(jobMap.get(jobId)!);
      });

      render(<StatefulWorkbench client={client} livePolicy={live} />);
      await screen.findByLabelText('分层策略文档导航');
      fireEvent.click(screen.getByRole('button', { name: /静态风险检查/ }));
      await waitFor(() => {
        expect(screen.getByTestId('policy-verification-summary')).toBeInTheDocument();
      });
      return { submittedReqs, live };
    };

    // 1. Medium-only finding (`validate.clean = false`) MUST NOT reach verified badge,
    //    and `validate` request MUST NOT carry `perimeter_preset` while a real `perimeter` job IS submitted.
    const { submittedReqs } = await runScenario({
      validate: {
        gate_passed: null,
        result: {
          clean: false,
          findings: [
            {
              kind: 'MissingIsolationKey',
              severity: 'medium',
              policy_id: 'role_coder_fs_read',
              message: 'Medium-severity isolation defect blocks verification',
            },
          ],
          warnings: [],
        },
      },
      compare: {},
      perimeter: {},
    });
    const validateReq = submittedReqs.find((r) => r.kind === 'validate');
    const perimeterReq = submittedReqs.find((r) => r.kind === 'perimeter');
    expect(validateReq).toBeDefined();
    expect(validateReq?.perimeter_preset).toBeUndefined();
    expect(perimeterReq).toBeDefined();
    expect(perimeterReq?.perimeter_preset).toBe('grimsel-standard');
    expect(screen.getByTestId('policy-verification-status')).toHaveAttribute(
      'data-verification-state',
      'stale_or_failed',
    );
    expect(screen.getByTestId('policy-validate-clean')).toHaveTextContent('validate.clean=false');

    // 2. Missing / mismatched `model_hash` identity MUST NOT reach verified badge
    await runScenario({
      validate: { model_hash: null },
      compare: { model_hash: 'sha256:mismatched-hash' },
      perimeter: {},
    });
    expect(screen.getByTestId('policy-verification-status')).toHaveAttribute(
      'data-verification-state',
      'stale_or_failed',
    );
    expect(screen.getByTestId('policy-verification-identity-error')).toBeInTheDocument();

    // 3. Warning-only response (all gates clean, matching model_hash, but non-empty warnings)
    //    surfaces warnings visibly and MUST NOT reach verified badge
    await runScenario({
      validate: {
        warnings: ['Schema version compatibility notice: bundle schema differs from embedded snapshot'],
      },
      compare: {},
      perimeter: {},
    });
    expect(screen.getByTestId('policy-verification-status')).toHaveAttribute(
      'data-verification-state',
      'stale_or_failed',
    );
    expect(screen.getByTestId('policy-verification-warnings')).toHaveTextContent(
      'Schema version compatibility notice',
    );

    // 4. Real perimeter failure (`gate_passed: false` + violation) MUST NOT reach verified badge
    await runScenario({
      validate: {},
      compare: {},
      perimeter: {
        gate_passed: false,
        result: {
          clean: false,
          violations: [
            {
              dimension: 'network',
              check_id: 'network:egress_positive_conf_bound',
              env: {
                principal: 'Box::Agent',
                action: 'Box::Action::"http:request"',
                resource: 'Box::Resource',
              },
              message: 'Egress sink missing positive payload_conf_classes bound',
              outcome: { status: 'counterexample', witness: makeWitness('Allow', 'http:request') },
            },
          ],
          warnings: [],
        },
      },
    });
    expect(screen.getByTestId('policy-verification-status')).toHaveAttribute(
      'data-verification-state',
      'stale_or_failed',
    );
    expect(screen.getByTestId('policy-perimeter-gate')).toHaveTextContent(
      'perimeter.gate_passed=false',
    );
    expect(screen.getByTestId('policy-perimeter-violations')).toHaveTextContent(
      'Egress sink missing positive payload_conf_classes bound',
    );

    // 5. All gates clean, zero warnings, verified live model_hash -> green verified badge
    await runScenario({
      validate: {},
      compare: {},
      perimeter: {},
    });
    expect(screen.getByTestId('policy-verification-status')).toHaveAttribute(
      'data-verification-state',
      'verified',
    );
    expect(screen.getByTestId('policy-verification-status')).toHaveTextContent('已验证线上 model_hash');
  });

  it('preserves unsaved document edits across Document -> Compiled Bundle -> Document round-trip and guards switching to another document from Compiled Bundle', async () => {
    const { mock, client } = makeMockClient();
    const live = mock.getPolicies();
    const getDocSpy = vi.spyOn(client, 'getPolicyDocument');

    render(
      <PolicyWorkbench
        client={client}
        livePolicy={live}
        draftSource={live.source}
        onDraftChange={() => {}}
        onPolicyUpdated={async () => {}}
        boundAnalysis={null}
        onAnalysisComplete={() => {}}
        jumpTarget={null}
        onJumpToSpan={() => {}}
        onOpenPanel2WithDraft={() => {}}
      />,
    );

    const nav = await screen.findByLabelText('分层策略文档导航');
    const editor = screen.getByLabelText('Dogwood Policy Editor') as HTMLTextAreaElement;
    const editedValue = `${editor.value}\n// unsaved draft surviving compiled preview`;
    fireEvent.change(editor, { target: { value: editedValue } });

    const loadsBeforeCompiled = getDocSpy.mock.calls.length;

    // Switch to Compiled Bundle view
    fireEvent.click(within(nav).getByRole('button', { name: /合并生效策略/ }));
    await waitFor(() => {
      expect(screen.getByRole('button', { name: '返回文档编辑' })).toBeInTheDocument();
    });

    // Return to document edit -> MUST NOT reload or drop unsaved edits
    fireEvent.click(screen.getByRole('button', { name: '返回文档编辑' }));
    await waitFor(() => {
      expect((screen.getByLabelText('Dogwood Policy Editor') as HTMLTextAreaElement).value).toBe(
        editedValue,
      );
    });
    expect(getDocSpy.mock.calls.length).toBe(loadsBeforeCompiled);

    // Switch back to Compiled Bundle, then click a DIFFERENT document -> confirmation guard triggers
    fireEvent.click(within(nav).getByRole('button', { name: /合并生效策略/ }));
    await waitFor(() => {
      expect(screen.getByRole('button', { name: '返回文档编辑' })).toBeInTheDocument();
    });
    fireEvent.click(within(nav).getByText('role-redactor'));
    const confirmModal = await screen.findByRole('dialog', { name: /存在未保存的文档修改/ });
    fireEvent.click(within(confirmModal).getByRole('button', { name: '继续编辑' }));

    // Returning again still has the exact unsaved draft
    fireEvent.click(screen.getByRole('button', { name: '返回文档编辑' }));
    await waitFor(() => {
      expect((screen.getByLabelText('Dogwood Policy Editor') as HTMLTextAreaElement).value).toBe(
        editedValue,
      );
    });
  });

  it('merges completions monotonically by updated_seq, paginates >1 page when ready_count is absent, consumes server ready_count, and treats Clean as non-actionable', async () => {
    const makeCompletion = (
      id: number,
      status: FileReviewStatus,
      updatedSeq: number,
    ): FileCompletionRecord => ({
      completion_id: id,
      request_id: `req-${id}`,
      workspace_id: 'team-dev',
      producer_id: 'oh-agent-alpha-01',
      object_ref: `inode:1:${id}:1`,
      object_version: 1,
      path: `/workspace/outbox/file-${id}.md`,
      content_sha256: 'c'.repeat(64),
      effective_conf: status === 'Clean' ? [] : ['secret:env:prod'],
      effective_integ: [],
      effective_conf_classes: status === 'Clean' ? [] : ['secret:env'],
      effective_integ_classes: [],
      review_status: status,
      model_hash: 'sha256:m1',
      created_at_ns: 1_750_000_000_000_000_000 + id,
      updated_at_ns: 1_750_000_000_000_000_000 + updatedSeq,
      updated_seq: updatedSeq,
    });

    // Unit check: monotonic updated_seq rejects stale snapshot
    const newer = makeCompletion(50, 'Clean', 20);
    const stale = makeCompletion(50, 'Ready', 10);
    expect(shouldAcceptCompletionUpdate(newer, stale)).toBe(false);
    expect(shouldAcceptCompletionUpdate(stale, newer)).toBe(true);
    const merged = mergeCompletionRecords(new Map([[50, newer]]), [stale]);
    expect(merged.get(50)?.review_status).toBe('Clean');

    // Scenario A: >1 page (105 records) WITHOUT ready_count + concurrent SSE transition to Clean
    // Records 1..105: #3 and #5 are Ready (beyond first 100 newest), #105 is Ready at seq 105,
    // #104 is Clean (non-actionable), all others Approved.
    const all105: FileCompletionRecord[] = [];
    for (let i = 1; i <= 105; i += 1) {
      const st: FileReviewStatus =
        i === 3 || i === 5 || i === 105 ? 'Ready' : i === 104 ? 'Clean' : 'Approved';
      all105.push(makeCompletion(i, st, i));
    }

    const { client } = makeMockClient();
    let sseCallback: ((rec: FileCompletionRecord) => void) | null = null;
    let resolveFirstPage!: (res: CompletionsResponse) => void;
    const firstPagePromise = new Promise<CompletionsResponse>((resolve) => {
      resolveFirstPage = resolve;
    });

    const listSpy = vi.spyOn(client, 'listCompletions').mockImplementation(async (query) => {
      if (query?.since_id !== undefined) {
        const page = all105
          .filter((c) => c.completion_id > query.since_id!)
          .slice(0, query.limit ?? 100);
        return {
          completions: page,
          latest_completion_id: 105,
        };
      }
      return firstPagePromise;
    });
    vi.spyOn(client, 'subscribeCompletionsStream').mockImplementation((_q, cbs) => {
      cbs.onOpen?.();
      sseCallback = cbs.onCompletion;
    });

    render(<AuditStreamView client={client} />);
    await waitFor(() => {
      expect(sseCallback).not.toBeNull();
    });

    // Concurrent SSE arrives BEFORE the initial snapshot resolves, updating #105 Ready -> Clean at seq 200
    sseCallback!(makeCompletion(105, 'Clean', 200));

    // Now the late HTTP snapshot resolves with #105 still showing Ready at seq 105 (and newest 100 = 105..6)
    resolveFirstPage({
      completions: [...all105].reverse().slice(0, 100),
      latest_completion_id: 105,
    });

    // Pagination must fetch #1..#5 so #3 and #5 (Ready) appear in badge (= 2),
    // while #105 stays Clean (NOT overwritten by stale seq 105) and #104 Clean is NOT counted!
    await waitFor(() => {
      const outboxTabBtn = screen.getByRole('button', { name: /发件箱文件完成与审批/ });
      expect(outboxTabBtn).toHaveTextContent('2');
    });
    expect(listSpy).toHaveBeenCalledWith(expect.objectContaining({ since_id: 0, limit: 100 }));

    // Open Clean record #105 in Outbox drawer -> verify Clean is non-actionable
    fireEvent.click(screen.getByRole('button', { name: /发件箱文件完成与审批/ }));
    await waitFor(() => {
      expect(screen.getByText('/workspace/outbox/file-105.md')).toBeInTheDocument();
    });
    const cleanRow = screen.getByText('/workspace/outbox/file-105.md').closest('tr')!;
    expect(within(cleanRow).getByText(/Clean/)).toBeInTheDocument();
    fireEvent.click(within(cleanRow).getByRole('button', { name: /查看审批详情|签发一次性审批单/ }));
    const cleanDrawer = await screen.findByRole('dialog', { name: /发件箱对象审批与释放 #105/ });
    expect(within(cleanDrawer).queryByRole('button', { name: '标记为 Rejected' })).not.toBeInTheDocument();
    expect(
      within(cleanDrawer).getByRole('button', { name: '签发版本绑定一次性审批单' }),
    ).toBeDisabled();
    cleanup();

    // Scenario B: Server provides `ready_count` covering Ready records past page 1
    const { client: client2 } = makeMockClient();
    let sse2: ((rec: FileCompletionRecord) => void) | null = null;
    vi.spyOn(client2, 'listCompletions').mockResolvedValueOnce({
      completions: [makeCompletion(200, 'Approved', 200), makeCompletion(199, 'Clean', 199)],
      latest_completion_id: 200,
      ready_count: 4,
    });
    vi.spyOn(client2, 'subscribeCompletionsStream').mockImplementation((_q, cbs) => {
      cbs.onOpen?.();
      sse2 = cbs.onCompletion;
    });

    render(<AuditStreamView client={client2} />);
    await waitFor(() => {
      expect(screen.getByRole('button', { name: /发件箱文件完成与审批/ })).toHaveTextContent('4');
    });

    // Live SSE adds #201 Ready -> badge becomes 5, then transitions #201 -> Clean -> badge drops back to 4
    sse2!(makeCompletion(201, 'Ready', 201));
    await waitFor(() => {
      expect(screen.getByRole('button', { name: /发件箱文件完成与审批/ })).toHaveTextContent('5');
    });
    sse2!(makeCompletion(201, 'Clean', 202));
    await waitFor(() => {
      expect(screen.getByRole('button', { name: /发件箱文件完成与审批/ })).toHaveTextContent('4');
    });
  });

  it('orders MockGrimselBackend.listCompletions(since_seq) ascending with ready_count and decodes both array and { items } registry envelopes', async () => {
    // 1. Typed wire field compile-time contract checks
    const guardCfg: TransitionGuardConfig = {
      actions: ['taint:endorse'],
      from_integ_classes_attr: 'dbox.transition.from_integ_classes',
      removed_integ_classes_attr: 'dbox.transition.removed_integ_classes',
      require_positive_from_integ_bound: true,
    };
    const regCfg: RegistryConsistencyConfig = {
      resources: [{ id: 'outbox', enabled: true, tags: ['res:outbox'], matchers: ['fs:/workspace/outbox/**'] }],
    };
    const jobOpts: AnalyzerJobOptions = {
      engine_mode: 'partitioned',
      export_static_ceiling: true,
    };
    const cleanStatus: FileReviewStatus = 'Clean';
    expect(guardCfg.from_integ_classes_attr).toBe('dbox.transition.from_integ_classes');
    expect(guardCfg.removed_integ_classes_attr).toBe('dbox.transition.removed_integ_classes');
    expect(regCfg.resources?.[0].enabled).toBe(true);
    expect(regCfg.resources?.[0].matchers).toEqual(['fs:/workspace/outbox/**']);
    expect(jobOpts.engine_mode).toBe('partitioned');
    expect(jobOpts.export_static_ceiling).toBe(true);
    expect(cleanStatus).toBe('Clean');

    // 2. MockGrimselBackend.listCompletions(since_seq) ascending updated_seq order on out-of-order updates
    const mock = new MockGrimselBackend();
    const initial = mock.listCompletions();
    expect(initial.completions.length).toBeGreaterThanOrEqual(2);
    expect(typeof initial.ready_count).toBe('number');
    expect('latest_updated_seq' in initial).toBe(false);

    const oldest = [...initial.completions].sort((a, b) => a.completion_id - b.completion_id)[0];
    const newest = [...initial.completions].sort((a, b) => b.completion_id - a.completion_id)[0];
    const baseSeq = Math.max(...initial.completions.map((c) => c.updated_seq ?? 0));

    // Update newest first, then oldest later -> oldest gets a HIGHER updated_seq despite lower completion_id
    const updatedNewest = mock.patchCompletionStatus(newest.completion_id, { status: 'Scanning' });
    const updatedOldest = mock.patchCompletionStatus(oldest.completion_id, { status: 'Rejected' });
    expect((updatedOldest.updated_seq ?? 0)).toBeGreaterThan(updatedNewest.updated_seq ?? 0);

    const delta = mock.listCompletions({ since_seq: baseSeq });
    expect(delta.completions.map((c) => c.completion_id)).toEqual([
      newest.completion_id,
      oldest.completion_id,
    ]);
    expect(delta.completions[0].updated_seq!).toBeLessThan(delta.completions[1].updated_seq!);
    expect(delta.ready_count).toBe(
      mock.listCompletions({ limit: 1000 }).completions.filter((c) => c.review_status === 'Ready')
        .length,
    );

    // 3. Shared array / { items } decoder for registry agents & resources
    expect(decodeListEnvelope([{ id: 'a' }])).toEqual([{ id: 'a' }]);
    expect(decodeListEnvelope({ items: [{ id: 'b' }] })).toEqual([{ id: 'b' }]);
    expect(decodeListEnvelope(null)).toEqual([]);

    const fetchMock = vi.fn();
    vi.stubGlobal('fetch', fetchMock);
    const liveClient = new GrimselApiClient({
      dboxBaseUrl: '/api/dbox',
      analyzerBaseUrl: '/api/analyzer',
      adminToken: 'token-for-test',
      analyzerApiToken: '',
      useMock: false,
      analyzerFallbackMock: false,
    });

    fetchMock.mockResolvedValueOnce(
      new Response(JSON.stringify([{ id: 'agent-arr', roles: ['coder'], workspaces: {} }]), {
        status: 200,
      }),
    );
    fetchMock.mockResolvedValueOnce(
      new Response(
        JSON.stringify({ items: [{ id: 'agent-env', roles: ['reviewer'], workspaces: {} }] }),
        { status: 200 },
      ),
    );
    fetchMock.mockResolvedValueOnce(
      new Response(
        JSON.stringify([{ id: 'res-arr', enabled: true, match: ['fs:/workspace/**'], tags: [] }]),
        { status: 200 },
      ),
    );
    fetchMock.mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          items: [{ id: 'res-env', enabled: true, match: ['fs:/tmp/**'], tags: [] }],
        }),
        { status: 200 },
      ),
    );

    expect((await liveClient.listRegistryAgents()).map((a) => a.id)).toEqual(['agent-arr']);
    expect((await liveClient.listRegistryAgents()).map((a) => a.id)).toEqual(['agent-env']);
    expect((await liveClient.listRegistryResources()).map((r) => r.id)).toEqual(['res-arr']);
    expect((await liveClient.listRegistryResources()).map((r) => r.id)).toEqual(['res-env']);
  });
});
