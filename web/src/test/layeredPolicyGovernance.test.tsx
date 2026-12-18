import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { GrimselConsole } from '../components/GrimselConsole';
import { PolicyWorkbench } from '../components/panel1/PolicyWorkbench';
import { GrimselApiClient } from '../lib/apiClient';
import { DOGWOOD_MONARCH_BUILTINS } from '../lib/monacoDogwood';
import { MockGrimselBackend } from '../mock/mockBackend';
import { GrimselApiError } from '../types/api';
import { syntheticKeyPrefix } from './testHelpers';

describe('Unified Registry, Policy Workbench, Structured Restrictions & Outbox Approval UI', () => {
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
    if (typeof window.localStorage?.clear === 'function') {
      window.localStorage.clear();
    }
    if (typeof window.sessionStorage?.clear === 'function') {
      window.sessionStorage.clear();
    }
  });

  function renderMockConsole() {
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
    render(<GrimselConsole clientOverride={client} hostContext={{ defaultMock: true }} />);
    return { mock, client };
  }

  it('renders server document_spans, PolicyBindings 「关联对象」 labels, 4 verification states, metadata drift warnings, and layered CRUD in PolicyWorkbench', async () => {
    renderMockConsole();

    await waitFor(() => {
      expect(screen.getByText('12')).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole('button', { name: /策略编排与热下发/ }));

    // Layered navigator renders all 4 layers, seeded documents, and server-computed document_spans (L1–L...)
    const nav = await screen.findByLabelText('分层策略文档导航');
    expect(within(nav).getByText('Global 全局基线')).toBeInTheDocument();
    expect(within(nav).getByText('Role 角色模板')).toBeInTheDocument();
    expect(within(nav).getByText('Workspace 工作区')).toBeInTheDocument();
    expect(within(nav).getByText('Resource 资源保护')).toBeInTheDocument();
    expect(within(nav).getByText('global-guardrails')).toBeInTheDocument();
    expect(within(nav).getByText('role-redactor')).toBeInTheDocument();
    expect(within(nav).getAllByText(/^L\d+–L\d+$/).length).toBeGreaterThanOrEqual(5);

    // PolicyBindings UI explicitly labeled as 「关联对象」 with .dw enforcement hint
    expect(screen.getByText('关联对象（治理元数据）')).toBeInTheDocument();
    expect(screen.getByLabelText('关联角色')).toBeInTheDocument();
    expect(screen.getByLabelText('关联工作区')).toBeInTheDocument();
    expect(screen.getByLabelText('关联资源')).toBeInTheDocument();
    expect(
      screen.getByText(/实际授权与拦截由 \.dw 规则正文执行/),
    ).toBeInTheDocument();

    // Verification state starts as explicit "未验证"
    const verStatus = screen.getByTestId('policy-verification-status');
    expect(verStatus).toHaveAttribute('data-verification-state', 'unverified');
    expect(verStatus).toHaveTextContent('未验证');

    // Run static check -> transitions to "已通过" matching current model_hash
    fireEvent.click(screen.getByRole('button', { name: /静态风险检查/ }));
    await waitFor(
      () => {
        expect(screen.getByTestId('policy-verification-status')).toHaveAttribute(
          'data-verification-state',
          'verified',
        );
        expect(screen.getByTestId('policy-verification-status')).toHaveTextContent(/已通过/);
      },
      { timeout: 3000 },
    );

    // Edit document -> immediately transitions to "已过期或未通过"
    const editor = screen.getByLabelText('Dogwood Policy Editor') as HTMLTextAreaElement;
    fireEvent.change(editor, { target: { value: `${editor.value}\n// edited rule note` } });
    await waitFor(() => {
      expect(screen.getByTestId('policy-verification-status')).toHaveAttribute(
        'data-verification-state',
        'stale_or_failed',
      );
      expect(screen.getByTestId('policy-verification-status')).toHaveTextContent('已过期或未通过');
    });

    // Trigger metadata drift warning by adding an unreferenced role to 「关联角色」 and running Dry-Run
    fireEvent.change(screen.getByLabelText('关联角色'), {
      target: { value: 'phantom-role' },
    });
    fireEvent.click(screen.getByRole('button', { name: /Dry-Run 回放 Diff/ }));
    await waitFor(() => {
      expect(screen.getByText('语法与语义校验通过')).toBeInTheDocument();
      expect(screen.getByText(/phantom-role/)).toBeInTheDocument();
    });

    // Create a new policy document (first verify reserved "validate" is rejected client-side)
    fireEvent.click(within(nav).getByRole('button', { name: /新建策略文件/ }));
    const createDialog = screen.getByRole('dialog', { name: /新建分层策略文件/ });
    fireEvent.change(within(createDialog).getByLabelText(/文档 ID/), {
      target: { value: 'validate' },
    });
    fireEvent.click(within(createDialog).getByRole('button', { name: '创建策略文档' }));
    await waitFor(() => {
      expect(within(createDialog).getByText(/保留名称 "validate"/)).toBeInTheDocument();
    });

    fireEvent.change(within(createDialog).getByLabelText(/文档 ID/), {
      target: { value: 'role-analyst' },
    });
    fireEvent.change(within(createDialog).getByLabelText(/用途说明/), {
      target: { value: '数据分析只读角色模板' },
    });
    fireEvent.click(within(createDialog).getByRole('button', { name: '创建策略文档' }));

    await waitFor(() => {
      expect(within(nav).getByText('role-analyst')).toBeInTheDocument();
      expect(screen.getByText(/策略文档 "role-analyst" 创建并热下发成功/)).toBeInTheDocument();
    });

    // Toggle role-reviewer enabled -> disabled
    const toggleBtn = within(nav).getByRole('switch', { name: '切换启用策略文档 role-reviewer' });
    expect(toggleBtn).toHaveAttribute('aria-checked', 'true');
    fireEvent.click(toggleBtn);
    await waitFor(() => {
      expect(
        within(nav).getByRole('switch', { name: '切换启用策略文档 role-reviewer' }),
      ).toHaveAttribute('aria-checked', 'false');
    });

    // Switch to Compiled Bundle read-only view consuming server assembled_source (zero flow_ok)
    fireEvent.click(within(nav).getByRole('button', { name: /合并生效策略/ }));
    await waitFor(() => {
      expect(
        screen.getByText(/合并生效策略（Compiled Bundle · 服务端单点组装 · 只读）/),
      ).toBeInTheDocument();
    });
    const compiledEditor = screen.getByLabelText('Dogwood Policy Editor') as HTMLTextAreaElement;
    expect(compiledEditor.readOnly).toBe(true);
    expect(compiledEditor.value).toContain('// === policy-document: global-guardrails');
    expect(compiledEditor.value).not.toContain('// === policy-document: role-reviewer');
    expect(compiledEditor.value).not.toContain('flow_ok');

    // Delete role-analyst via confirmation modal
    fireEvent.click(within(nav).getByRole('button', { name: '删除策略文档 role-analyst' }));
    const deleteDialog = screen.getByRole('dialog', { name: /确认删除策略文档：role-analyst/ });
    fireEvent.click(within(deleteDialog).getByRole('button', { name: '确认删除' }));
    await waitFor(() => {
      expect(within(nav).queryByText('role-analyst')).not.toBeInTheDocument();
    });
  });

  it('gracefully falls back to single-document mode when backend returns HTTP 404 for /v1/policies/documents', async () => {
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
    vi.spyOn(client, 'listPolicyDocuments').mockRejectedValue(
      new GrimselApiError(404, 'HTTP_404', 'Not Found'),
    );

    const live = mock.getPolicies();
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

    await waitFor(() => {
      expect(screen.getByRole('button', { name: /原子热下发/ })).toBeEnabled();
    });
    expect(screen.queryByLabelText('分层策略文档导航')).not.toBeInTheDocument();
    const editor = screen.getByLabelText('Dogwood Policy Editor') as HTMLTextAreaElement;
    expect(editor.readOnly).toBe(false);
  });

  it('operates Unified Registry 3-subtab view (multi-workspace Agents, namespaced Resources, acyclic Roles & Rollback notice)', async () => {
    renderMockConsole();

    fireEvent.click(screen.getByRole('button', { name: /统一注册表/ }));

    // 1. Agents sub-tab displays seeded multi-workspace memberships on oh-agent-alpha-01
    await waitFor(() => {
      expect(screen.getByText('oh-agent-alpha-01')).toBeInTheDocument();
    });
    const alphaRegRow = screen.getByText('oh-agent-alpha-01').closest('tr')!;
    expect(within(alphaRegRow).getByText('team-dev')).toBeInTheDocument();
    expect(within(alphaRegRow).getByText('prod-release')).toBeInTheDocument();

    // Create a new multi-workspace agent
    fireEvent.click(screen.getByRole('button', { name: /新建主体/ }));
    const agentDialog = screen.getByRole('dialog', { name: /新建注册表主体/ });
    fireEvent.change(within(agentDialog).getByLabelText(/主体 ID/), {
      target: { value: 'ops-deployer-09' },
    });
    fireEvent.click(within(agentDialog).getByRole('button', { name: /多工作区映射/ }));
    fireEvent.change(within(agentDialog).getByLabelText('多工作区 1 ID'), {
      target: { value: 'team-dev' },
    });
    fireEvent.change(within(agentDialog).getByLabelText('多工作区 1 角色'), {
      target: { value: 'coder' },
    });
    fireEvent.click(within(agentDialog).getByRole('button', { name: '保存主体' }));

    await waitFor(() => {
      expect(screen.getByText('ops-deployer-09')).toBeInTheDocument();
    });

    // 2. Resources sub-tab displays unified namespaced tag badges, shared & channel constraints
    fireEvent.click(screen.getByRole('button', { name: /资源 Resources/ }));
    await waitFor(() => {
      expect(screen.getByText('prod-migrations')).toBeInTheDocument();
      expect(screen.getByText('secret:env:prod')).toBeInTheDocument();
      expect(screen.getByText('meta:private')).toBeInTheDocument();
      expect(screen.getAllByText(/shared/).length).toBeGreaterThan(0);
    });

    // Create a new namespaced resource with match shorthand
    fireEvent.click(screen.getByRole('button', { name: /新建资源/ }));
    const resDialog = screen.getByRole('dialog', { name: /新建注册表资源/ });
    fireEvent.change(within(resDialog).getByLabelText(/资源 ID/), {
      target: { value: 'billing-api' },
    });
    fireEvent.change(within(resDialog).getByLabelText(/匹配简写列表/), {
      target: { value: 'http:POST billing.internal/v1/payouts/**' },
    });
    fireEvent.change(within(resDialog).getByLabelText(/统一标签/), {
      target: { value: 'secret:pci, res:billing' },
    });
    fireEvent.click(within(resDialog).getByRole('button', { name: '保存资源' }));

    await waitFor(() => {
      expect(screen.getByText('billing-api')).toBeInTheDocument();
      expect(screen.getByText('secret:pci')).toBeInTheDocument();
      expect(screen.getByText('res:billing')).toBeInTheDocument();
    });

    // 3. Roles sub-tab: create role & verify cycle rejection
    fireEvent.click(screen.getByRole('button', { name: /角色继承 Roles/ }));
    await waitFor(() => {
      expect(screen.getAllByText('coder').length).toBeGreaterThan(0);
      expect(screen.getAllByText('env-redactor').length).toBeGreaterThan(0);
    });

    fireEvent.click(screen.getByRole('button', { name: /新建角色/ }));
    const roleDialog = screen.getByRole('dialog', { name: /新建角色继承/ });
    fireEvent.change(within(roleDialog).getByLabelText(/角色 ID/), {
      target: { value: 'security-auditor' },
    });
    fireEvent.click(within(roleDialog).getByLabelText('reviewer'));
    fireEvent.click(within(roleDialog).getByRole('button', { name: '保存角色' }));

    await waitFor(() => {
      expect(screen.getAllByText('security-auditor').length).toBeGreaterThanOrEqual(1);
    });

    // Attempt cycle: edit reviewer -> inherit coder
    const reviewerRow = Array.from(document.querySelectorAll('tbody tr')).find(
      (tr) => tr.querySelector('td')?.textContent?.trim() === 'reviewer',
    ) as HTMLElement;
    fireEvent.click(within(reviewerRow).getByRole('button', { name: /编辑/ }));
    const editRoleDialog = screen.getByRole('dialog', { name: /编辑角色继承：reviewer/ });
    fireEvent.click(within(editRoleDialog).getByLabelText('coder'));
    fireEvent.click(within(editRoleDialog).getByRole('button', { name: '保存角色' }));
    await waitFor(() => {
      expect(within(editRoleDialog).getByText(/cycle/i)).toBeInTheDocument();
    });
    fireEvent.click(within(editRoleDialog).getByRole('button', { name: '取消' }));

    // 4. Open Model Rollback modal and verify non-erasure runtime notice
    fireEvent.click(screen.getByRole('button', { name: /模型回滚/ }));
    const rollbackDialog = await screen.findByRole('dialog', {
      name: /Security Model Bundle 回滚/,
    });
    expect(
      within(rollbackDialog).getByText(/绝不擦除已发生的主体\/对象污点/),
    ).toBeInTheDocument();
    fireEvent.click(within(rollbackDialog).getByRole('button', { name: '取消' }));
  });

  it('displays structured AgentRestrictions, 3 independent control actions, Agent Keys + Delegation Permits, and Outbox object-version Release Approval', async () => {
    renderMockConsole();

    // 1. AgentsView shows multi-workspace badge & structured restrictions
    await waitFor(() => {
      expect(screen.getByText('oh-agent-alpha-01')).toBeInTheDocument();
      expect(screen.getByText('research-crawler-07')).toBeInTheDocument();
    });

    const alphaMultiWs = screen.getByTestId('multi-workspace-oh-agent-alpha-01');
    expect(alphaMultiWs).toHaveTextContent('team-dev');
    expect(alphaMultiWs).toHaveTextContent('prod-release');

    const crawlerRow = screen.getByText('research-crawler-07').closest('tr')!;
    expect(within(crawlerRow).getByText(/管理员隔离/)).toBeInTheDocument();
    expect(within(crawlerRow).getByText(/任务超期/)).toBeInTheDocument();
    expect(within(crawlerRow).getByText(/委托风险/)).toBeInTheDocument();

    // Action A: Reset risk score -> clears ONLY 委托风险, keeps 管理员隔离 & 任务超期
    fireEvent.click(within(crawlerRow).getByRole('button', { name: '重置风险分' }));
    const resetDialog = await screen.findByRole('dialog', {
      name: /重置委托风险分：research-crawler-07/,
    });
    fireEvent.click(within(resetDialog).getByRole('button', { name: '确认重置风险分' }));
    await waitFor(() => {
      const updatedRow = screen.getByText('research-crawler-07').closest('tr')!;
      expect(within(updatedRow).queryByText(/委托风险/)).not.toBeInTheDocument();
      expect(within(updatedRow).getByText(/管理员隔离/)).toBeInTheDocument();
      expect(within(updatedRow).getByText(/任务超期/)).toBeInTheDocument();
    });

    // Action B: Unquarantine manual admin isolation -> keeps 任务超期
    const crawlerRow2 = screen.getByText('research-crawler-07').closest('tr')!;
    fireEvent.click(within(crawlerRow2).getByRole('button', { name: '解除手动隔离' }));
    const unqDialog = await screen.findByRole('dialog', {
      name: /解除手动隔离：research-crawler-07/,
    });
    fireEvent.click(within(unqDialog).getByRole('button', { name: '确认解除手动隔离' }));
    await waitFor(() => {
      const updatedRow = screen.getByText('research-crawler-07').closest('tr')!;
      expect(within(updatedRow).queryByText(/管理员隔离/)).not.toBeInTheDocument();
      expect(within(updatedRow).getByText(/任务超期/)).toBeInTheDocument();
    });

    // Action C: Close expired task -> removes 任务超期 restriction and restores 手动隔离 button
    const crawlerRow3 = screen.getByText('research-crawler-07').closest('tr')!;
    fireEvent.click(within(crawlerRow3).getByRole('button', { name: '关闭超期任务' }));
    const closeTaskDialog = await screen.findByRole('dialog', {
      name: /关闭超期任务：research-crawler-07/,
    });
    fireEvent.click(within(closeTaskDialog).getByRole('button', { name: '确认关闭超期任务' }));
    await waitFor(() => {
      const updatedRow = screen.getByText('research-crawler-07').closest('tr')!;
      expect(within(updatedRow).queryByText(/任务超期/)).not.toBeInTheDocument();
      expect(within(updatedRow).getByRole('button', { name: '手动隔离' })).toBeInTheDocument();
    });

    // 2. Credential drawer uses unified Agent Key / Delegation Permit terminology (zero ScopedToken/node_token)
    fireEvent.click(screen.getByRole('button', { name: /主体密钥管理/ }));
    const keyDrawer = await screen.findByRole('dialog', { name: /主体密钥与任务委托单管理/ });
    expect(keyDrawer.textContent).not.toContain('ScopedToken');
    expect(keyDrawer.textContent).not.toContain('node_token');
    fireEvent.change(within(keyDrawer).getByPlaceholderText('oh-agent-gamma-09'), {
      target: { value: 'oh-agent-gamma-09' },
    });
    fireEvent.click(within(keyDrawer).getByRole('button', { name: '签发主体密钥' }));
    await waitFor(() => {
      expect(within(keyDrawer).getByText(new RegExp(syntheticKeyPrefix('agt')))).toBeInTheDocument();
    });
    fireEvent.click(within(keyDrawer).getByRole('button', { name: '关闭抽屉' }));

    // 3. Switch to Audit Stream -> verify zero flow_ok, model_hash badge, objective tags
    fireEvent.click(screen.getByRole('button', { name: /风控拦截流与审批/ }));
    await waitFor(() => {
      expect(screen.getByText('global_ifc_conf_egress_guard')).toBeInTheDocument();
      expect(screen.getAllByText(/^model:/).length).toBeGreaterThan(0);
      expect(screen.getByText('res:internal-net')).toBeInTheDocument();
      expect(screen.getByText('res:migrations')).toBeInTheDocument();
    });
    expect(screen.queryByText(/flow_ok/)).not.toBeInTheDocument();

    // 4. Switch to Outbox File Completions -> verify statuses & object-version Release Approval flow
    fireEvent.click(screen.getByRole('button', { name: /发件箱文件完成与审批/ }));
    await waitFor(() => {
      expect(screen.getByText(/Rejected · 已拦截待审批/)).toBeInTheDocument();
      expect(screen.getByText(/Ready · 待审核/)).toBeInTheDocument();
      expect(screen.getByText(/Scanning · 扫描中/)).toBeInTheDocument();
      expect(screen.getByText(/Approved · 已放行/)).toBeInTheDocument();
    });

    // Open version-bound Release Approval drawer for the Rejected completion record
    const rejectedBadge = screen.getByText(/Rejected · 已拦截待审批/);
    const rejectedRow = rejectedBadge.closest('tr')!;
    fireEvent.click(within(rejectedRow).getByRole('button', { name: /签发一次性审批单/ }));

    const approvalDrawer = await screen.findByRole('dialog', {
      name: /发件箱对象审批与释放/,
    });
    expect(within(approvalDrawer).getByText(/锁定版本/)).toBeInTheDocument();
    expect(within(approvalDrawer).getByText(/内容绑定哈希/)).toBeInTheDocument();

    // Issue version-bound Release Approval and execute immediate release to Approved
    fireEvent.click(
      within(approvalDrawer).getByRole('button', { name: '签发版本绑定一次性审批单' }),
    );
    await waitFor(() => {
      expect(within(approvalDrawer).getByText(/一次性审批单已签发/)).toBeInTheDocument();
      expect(within(approvalDrawer).getByText(/grp_apr_/)).toBeInTheDocument();
    });

    fireEvent.click(
      within(approvalDrawer).getByRole('button', { name: '使用审批单立即释放对象' }),
    );
    await waitFor(() => {
      expect(
        within(approvalDrawer).getByText(/已完成一次性降级释放并标记为 Approved/),
      ).toBeInTheDocument();
    });
  });

  it('keeps verified badge stable across Static Risk Check -> Dry-Run on dirty doc edits and resets state on Revert', async () => {
    const { client } = renderMockConsole();
    const validateDocSpy = vi.spyOn(client, 'validatePolicyDocument');
    const submitJobSpy = vi.spyOn(client, 'submitAnalyzerJob');

    await waitFor(() => {
      expect(screen.getByText('12')).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole('button', { name: /策略编排与热下发/ }));
    await screen.findByLabelText('分层策略文档导航');

    // Edit document directly without running Dry-Run first
    const editor = screen.getByLabelText('Dogwood Policy Editor') as HTMLTextAreaElement;
    fireEvent.change(editor, { target: { value: `${editor.value}\n// candidate verification comment` } });

    // Click Static Risk Check -> must call validatePolicyDocument(replay_diff: false) first and pass candidate model_hash
    fireEvent.click(screen.getByRole('button', { name: /静态风险检查/ }));
    await waitFor(
      () => {
        expect(screen.getByTestId('policy-verification-status')).toHaveAttribute(
          'data-verification-state',
          'verified',
        );
      },
      { timeout: 3000 },
    );

    expect(validateDocSpy).toHaveBeenCalledWith(
      expect.objectContaining({ replay_diff: false }),
    );
    const submittedValidate = submitJobSpy.mock.calls
      .map(([arg]) => arg)
      .find((arg) => arg.kind === 'validate');
    expect(submittedValidate).toBeDefined();
    expect(submittedValidate?.perimeter_preset).toBeUndefined();
    expect(submittedValidate?.model_hash).toBeUndefined();
    expect(submitJobSpy).toHaveBeenCalledWith(
      expect.objectContaining({
        kind: 'perimeter',
        perimeter_preset: 'grimsel-standard',
      }),
    );
    expect(screen.getByTestId('policy-verification-status')).toHaveTextContent('候选草稿');

    // Immediately click Dry-Run on the EXACT SAME unedited draft -> verified badge MUST stay verified!
    fireEvent.click(screen.getByRole('button', { name: /Dry-Run 回放 Diff/ }));
    await waitFor(() => {
      expect(screen.getByText('语法与语义校验通过')).toBeInTheDocument();
    });
    expect(screen.getByTestId('policy-verification-status')).toHaveAttribute(
      'data-verification-state',
      'verified',
    );

    // Click Revert -> clears dryRunResult and restores clean state
    fireEvent.click(screen.getByRole('button', { name: '还原为线上版' }));
    await waitFor(() => {
      expect(screen.queryByText('语法与语义校验通过')).not.toBeInTheDocument();
    });
  });

  it('enforces restriction-specific buttons in AgentsView, preserves global roles in AccessGovernanceView, locks endorse labels in Outbox drawer, and covers Monarch builtins', async () => {
    // 1. Monarch tokenizer builtins cover all transition.* and delegation.* sub-identifiers
    const builtins = DOGWOOD_MONARCH_BUILTINS;
    for (const kw of [
      'from_conf',
      'to_conf',
      'removed_conf',
      'removed_conf_classes',
      'from_integ',
      'to_integ',
      'removed_integ',
      'submitter',
      'requester',
      'approver',
      'origin',
      'chain',
      'hop_count',
      'scopes',
      'task_id',
      'in_scope',
    ]) {
      expect(builtins).toContain(kw);
    }

    // 2. AgentsView: agent with taint-only risk (restrictions: []) must NOT show 重置风险分;
    // task_ttl-only quarantined agent must show 手动隔离 + 关闭超期任务 (NOT 解除手动隔离), and show expiry.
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
    const expNs = Date.UTC(2026, 6, 1, 12, 0, 0) * 1_000_000;
    const baseAgents = mock.listAgents();
    vi.spyOn(client, 'listAgents').mockResolvedValue([
      ...baseAgents,
      {
        agent_id: 'agent-taint-only',
        group_id: 'team-dev',
        workspace_id: 'team-dev',
        mode: 'grimsel-box',
        status: 'online',
        last_seen_ns: Date.now() * 1_000_000,
        policy_generation: 12,
        taints: { conf: [], integ: ['untrusted:web'] },
        risk: 2,
        quarantined: false,
        restrictions: [],
        restrictions_present: true,
        deny_count: 0,
      },
      {
        agent_id: 'agent-ttl-only',
        group_id: 'team-dev',
        workspace_id: 'team-dev',
        mode: 'grimsel-box',
        status: 'online',
        last_seen_ns: Date.now() * 1_000_000,
        policy_generation: 12,
        taints: { conf: [], integ: [] },
        risk: 100,
        quarantined: true,
        restrictions: [
          {
            source: 'task_ttl',
            reason: 'task exceeded max ttl',
            scope: 'task-expired-9',
            expires_at_ns: expNs,
          },
        ],
        restrictions_present: true,
        deny_count: 0,
      },
    ]);
    render(<GrimselConsole clientOverride={client} hostContext={{ defaultMock: true }} />);

    await waitFor(() => {
      expect(screen.getByText('agent-taint-only')).toBeInTheDocument();
      expect(screen.getByText('agent-ttl-only')).toBeInTheDocument();
    });

    const taintOnlyRow = screen.getByText('agent-taint-only').closest('tr')!;
    expect(within(taintOnlyRow).queryByRole('button', { name: '重置风险分' })).not.toBeInTheDocument();
    expect(within(taintOnlyRow).getByRole('button', { name: '手动隔离' })).toBeInTheDocument();

    const ttlOnlyRow = screen.getByText('agent-ttl-only').closest('tr')!;
    expect(within(ttlOnlyRow).queryByRole('button', { name: '解除手动隔离' })).not.toBeInTheDocument();
    expect(within(ttlOnlyRow).getByRole('button', { name: '手动隔离' })).toBeInTheDocument();
    expect(within(ttlOnlyRow).getByRole('button', { name: '关闭超期任务' })).toBeInTheDocument();
    expect(within(ttlOnlyRow).getByText(/至 /)).toBeInTheDocument();

    // 3. AccessGovernanceView: multi-workspace agent with global roles displays AND preserves global roles
    mock.upsertRegistryAgent('hybrid-agent-1', {
      id: 'hybrid-agent-1',
      roles: ['reviewer'],
      workspaces: { 'team-dev': ['coder'] },
    });
    fireEvent.click(screen.getByRole('button', { name: /统一注册表/ }));
    await waitFor(() => {
      expect(screen.getByText('hybrid-agent-1')).toBeInTheDocument();
    });
    const hybridRow = screen.getByText('hybrid-agent-1').closest('tr')!;
    expect(within(hybridRow).getByText(/全局: reviewer/)).toBeInTheDocument();
    expect(within(hybridRow).getByText('team-dev')).toBeInTheDocument();

    fireEvent.click(within(hybridRow).getByRole('button', { name: /编辑/ }));
    const editAgentDialog = await screen.findByRole('dialog', {
      name: /编辑注册表主体：hybrid-agent-1/,
    });
    const globalRolesInput = within(editAgentDialog).getByLabelText(
      /全局附加角色/,
    ) as HTMLInputElement;
    expect(globalRolesInput.value).toBe('reviewer');
    fireEvent.click(within(editAgentDialog).getByRole('button', { name: '保存主体' }));
    await waitFor(() => {
      const updatedHybrid = screen.getByText('hybrid-agent-1').closest('tr')!;
      expect(within(updatedHybrid).getByText(/全局: reviewer/)).toBeInTheDocument();
    });

    // 4. Outbox Release Approval drawer: endorse locks to_conf & initializes to_integ='', clears result on edit, disables on Pending
    const integCompletion = {
      completion_id: 901,
      request_id: 'req-integ-901',
      workspace_id: 'team-dev',
      producer_id: 'oh-agent-alpha-01',
      object_ref: 'inode:7:901:0',
      object_version: 2,
      path: '/workspace/outbox/web-summary.md',
      content_sha256: 'b'.repeat(64),
      effective_conf: [] as string[],
      effective_integ: ['untrusted:web'],
      effective_conf_classes: [] as string[],
      effective_integ_classes: ['untrusted:web'],
      review_status: 'Rejected' as const,
      review_reason: 'untrusted web content',
      reviewer_id: 'redactor',
      model_hash: 'sha256:test',
      created_at_ns: Date.now() * 1_000_000,
      updated_at_ns: Date.now() * 1_000_000,
    };
    const pendingCompletion = {
      ...integCompletion,
      completion_id: 902,
      request_id: 'req-pending-902',
      object_ref: 'inode:7:902:0',
      path: '/workspace/outbox/in-progress.md',
      content_sha256: '',
      review_status: 'Pending' as const,
    };
    // Return ascending order to verify client sorts descending (902 before 901)
    vi.spyOn(client, 'listCompletions').mockResolvedValue({
      completions: [integCompletion, pendingCompletion],
      latest_completion_id: 902,
    });
    const endorseSpy = vi.spyOn(client, 'endorseObject').mockResolvedValue({
      object_id: integCompletion.object_ref,
      object_ref: integCompletion.object_ref,
      version: 3,
      object_version: 3,
      label: { conf: [], integ: [] },
    });

    fireEvent.click(screen.getByRole('button', { name: /风控拦截流与审批/ }));
    fireEvent.click(screen.getByRole('button', { name: /发件箱文件完成与审批/ }));

    await waitFor(() => {
      expect(screen.getByText('/workspace/outbox/web-summary.md')).toBeInTheDocument();
      expect(screen.getByText('/workspace/outbox/in-progress.md')).toBeInTheDocument();
    });

    // Verify descending order (902 in-progress.md before 901 web-summary.md)
    const rows = Array.from(document.querySelectorAll('tbody tr')) as HTMLElement[];
    expect(rows[0].textContent).toContain('/workspace/outbox/in-progress.md');
    expect(rows[1].textContent).toContain('/workspace/outbox/web-summary.md');

    // Open Pending row -> issue button disabled
    fireEvent.click(within(rows[0]).getByRole('button', { name: /查看审批详情|签发一次性审批单/ }));
    const pendingDrawer = await screen.findByRole('dialog', { name: /发件箱对象审批与释放/ });
    expect(
      within(pendingDrawer).getByRole('button', { name: '签发版本绑定一次性审批单' }),
    ).toBeDisabled();
    fireEvent.click(within(pendingDrawer).getByRole('button', { name: '关闭抽屉' }));

    // Open integrity-tainted Rejected row -> auto-selects taint:endorse, locks to_conf, initializes to_integ=''
    fireEvent.click(within(rows[1]).getByRole('button', { name: /签发一次性审批单/ }));
    const endorseDrawer = await screen.findByRole('dialog', { name: /发件箱对象审批与释放/ });
    const actionSelect = within(endorseDrawer).getByLabelText('发件箱审批动作') as HTMLSelectElement;
    expect(actionSelect.value).toBe('taint:endorse');
    const toConfInput = within(endorseDrawer).getByLabelText('发件箱目标 Conf 标签') as HTMLInputElement;
    const toIntegInput = within(endorseDrawer).getByLabelText('发件箱目标 Integ 标签') as HTMLInputElement;
    expect(toConfInput).toBeDisabled();
    expect(toConfInput.value).toBe('');
    expect(toIntegInput.value).toBe('');

    // Issue approval, verify changing an input clears outboxApprovalResult, then re-issue and execute release
    fireEvent.click(
      within(endorseDrawer).getByRole('button', { name: '签发版本绑定一次性审批单' }),
    );
    await waitFor(() => {
      expect(within(endorseDrawer).getByText(/一次性审批单已签发/)).toBeInTheDocument();
    });
    fireEvent.change(toIntegInput, { target: { value: 'untrusted:other' } });
    expect(within(endorseDrawer).queryByText(/一次性审批单已签发/)).not.toBeInTheDocument();
    fireEvent.change(toIntegInput, { target: { value: '' } });

    fireEvent.click(
      within(endorseDrawer).getByRole('button', { name: '签发版本绑定一次性审批单' }),
    );
    await waitFor(() => {
      expect(within(endorseDrawer).getByText(/一次性审批单已签发/)).toBeInTheDocument();
    });
    fireEvent.click(
      within(endorseDrawer).getByRole('button', { name: '使用审批单立即释放对象' }),
    );
    await waitFor(() => {
      expect(endorseSpy).toHaveBeenCalledWith(
        expect.objectContaining({
          object_id: integCompletion.object_ref,
          remove_defects: ['untrusted:web'],
        }),
      );
    });
  });
});
