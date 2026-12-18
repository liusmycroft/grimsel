import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it } from 'vitest';
import { GrimselConsole } from '../components/GrimselConsole';
import { GrimselApiClient } from '../lib/apiClient';
import { MockGrimselBackend } from '../mock/mockBackend';

describe('GrimselConsole end-to-end UI flows (Mock Mode)', () => {
  afterEach(() => {
    cleanup();
    if (typeof window.localStorage?.clear === 'function') {
      window.localStorage.clear();
    }
    if (typeof window.sessionStorage?.clear === 'function') {
      window.sessionStorage.clear();
    }
  });

  function renderMockConsole(conversationId?: string) {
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
    render(
      <GrimselConsole
        clientOverride={client}
        hostContext={{ defaultMock: true, conversationId }}
      />,
    );
    return { mock, client };
  }

  it('renders Grimsel header, shows budget & unconfigured quota, inspects Deny drawer with to_label.integ preserved', async () => {
    renderMockConsole('oh-conv-88');

    expect(screen.getByText('Grimsel')).toBeInTheDocument();
    await waitFor(() => {
      expect(screen.getByText('oh-agent-alpha-01')).toBeInTheDocument();
      // Group with egress_budget_max_bytes === null shows explicit "未启用配额"
      expect(screen.getAllByText('未启用配额').length).toBeGreaterThan(0);
    });
    expect(screen.queryByText('oh-agent-beta-02')).not.toBeInTheDocument();

    // Jump to Audit Stream via "查看拦截"
    const inspectButtons = screen.getAllByRole('button', { name: /查看拦截/ });
    fireEvent.click(inspectButtons[0]);

    await waitFor(() => {
      expect(screen.getByText('global_ifc_conf_egress_guard')).toBeInTheDocument();
    });
    expect(screen.queryByText(/flow_ok/)).not.toBeInTheDocument();

    // Click audit record row to open detail drawer
    fireEvent.click(screen.getByText('global_ifc_conf_egress_guard'));
    await waitFor(() => {
      expect(screen.getByText('多跳委托链视图')).toBeInTheDocument();
      expect(screen.getByText(/跨 Agent 污点因果图/)).toBeInTheDocument();
      // Integrity tags are pre-populated for to_label.integ
      expect(screen.getByLabelText('目标 Integ 标签')).toHaveValue('untrusted:web');
    });
  });

  it('switches to Panel 2, runs Inconclusive bounded check without green pass, and locates source span back to Panel 1', async () => {
    renderMockConsole();

    await waitFor(() => {
      expect(screen.getByText('12')).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole('button', { name: /Panel 2/ }));
    fireEvent.click(screen.getByRole('button', { name: /变更无扩权门禁与反例/ }));
    const bmcCheckbox = screen.getByLabelText(/允许有界 BMC/);
    fireEvent.click(bmcCheckbox);
    fireEvent.click(screen.getByRole('button', { name: /执行形式化门禁验证/ }));

    await waitFor(
      () => {
        const badges = screen.getAllByText('Inconclusive');
        expect(badges.length).toBeGreaterThan(0);
        expect(screen.getByText(/严禁视为绿色通过门禁/)).toBeInTheDocument();
      },
      { timeout: 3000 },
    );

    fireEvent.click(screen.getByRole('button', { name: /4D 边界与 6 类缺陷台/ }));
    await waitFor(() => {
      expect(screen.getAllByRole('button', { name: /定位源码/ }).length).toBeGreaterThan(0);
    });
    fireEvent.click(screen.getAllByRole('button', { name: /定位源码/ })[0]);

    await waitFor(() => {
      expect(screen.getByText(/Dogwood 策略工作台/)).toBeInTheDocument();
      expect(screen.getByLabelText('Dogwood Policy Editor')).toBeInTheDocument();
    });
  });

  it('invalidates stale static check on draft edit and renders lhs/rhs TraceWitness accurately', async () => {
    renderMockConsole();

    await waitFor(() => {
      expect(screen.getByText('12')).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole('button', { name: /策略编排与热下发/ }));
    await waitFor(() => {
      expect(screen.getByText(/\+ 插入演示越权规则/)).toBeInTheDocument();
    });

    // Run static check on unsafe draft
    fireEvent.click(screen.getByText(/\+ 插入演示越权规则/));
    fireEvent.click(screen.getByRole('button', { name: /静态风险检查/ }));
    await waitFor(
      () => {
        expect(screen.getByText('UnconditionalPermitBypassingTemporalGuard')).toBeInTheDocument();
      },
      { timeout: 3000 },
    );

    // Edit draft -> stale analysis must immediately invalidate
    const editor = screen.getByLabelText('Dogwood Policy Editor') as HTMLTextAreaElement;
    fireEvent.change(editor, { target: { value: `${editor.value}\n// edited` } });
    await waitFor(() => {
      expect(screen.getByText(/历史静态分析与门禁结果已自动失效/)).toBeInTheDocument();
    });

    // Jump to Panel 2 -> run no-new-access -> verify rhs=old DENY and lhs=new ALLOW
    fireEvent.click(screen.getByRole('button', { name: /在 Panel 2 深度分析/ }));
    const cmpTabBtn = await screen.findByRole('button', { name: /变更无扩权门禁与反例/ });
    fireEvent.click(cmpTabBtn);
    fireEvent.click(screen.getByRole('button', { name: /执行形式化门禁验证/ }));

    await waitFor(
      () => {
        expect(screen.getByText('TraceWitness 攻击路径时间线')).toBeInTheDocument();
        expect(screen.getByTestId('witness-old-verdict')).toHaveTextContent('旧策略 (rhs)');
        expect(screen.getByTestId('witness-old-verdict')).toHaveTextContent('DENY');
        expect(screen.getByTestId('witness-new-verdict')).toHaveTextContent('新策略 (lhs)');
        expect(screen.getByTestId('witness-new-verdict')).toHaveTextContent('ALLOW');
      },
      { timeout: 3000 },
    );
  });

  it('never writes adminToken to localStorage when saving connection settings', async () => {
    renderMockConsole();

    await waitFor(() => {
      expect(screen.getByText('12')).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole('button', { name: '连接配置' }));
    const tokenInput = screen.getByPlaceholderText('输入管理员密钥');
    fireEvent.change(tokenInput, { target: { value: 'super-secret-admin-key' } });
    fireEvent.click(screen.getByRole('button', { name: /保存并应用/ }));

    await waitFor(() => {
      expect(screen.queryByPlaceholderText('输入管理员密钥')).not.toBeInTheDocument();
    });

    if (typeof window.localStorage?.getItem === 'function') {
      const stored = window.localStorage.getItem('grimsel:connection-config:v1') || '';
      expect(stored).not.toContain('super-secret-admin-key');
      expect(stored).not.toContain('adminToken');
    }
  });
});
