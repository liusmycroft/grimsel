import { act, cleanup, fireEvent, render, waitFor, within } from '@testing-library/react';
import { GrimselApiClient } from '@grimsel-web/lib/apiClient';
import type { AgentAsset, AuditDecisionsResponse, DecisionAuditRecord } from '@grimsel-web/types/api';
import { ConversationRuntimePanel } from './ConversationRuntimePanel';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  activate,
  CONFIG_STORAGE_KEY,
  DEFAULT_GATEWAY_ANALYZER_BASE,
  DEFAULT_GATEWAY_DBOX_BASE,
  DEFAULT_LOCAL_GRIMSEL_URL,
  loadExtensionConfig,
  matchesConversationId,
  readExtensionConfig,
  resolveExtensionConfig,
  saveExtensionConfig,
  type CanvasConversationPanelRegistration,
  type CanvasDisposer,
  type CanvasExtensionHost,
  type CanvasExtensionStorage,
  type CanvasPageMountContext,
} from './extension';

function createMemoryStorage(initial?: Record<string, unknown>): {
  storage: CanvasExtensionStorage;
  map: Map<string, unknown>;
  getSpy: ReturnType<typeof vi.fn>;
  setSpy: ReturnType<typeof vi.fn>;
} {
  const map = new Map<string, unknown>(Object.entries(initial || {}));
  const getSpy = vi.fn(async (key: string) => map.get(key) ?? null);
  const setSpy = vi.fn(async (key: string, value: string) => {
    map.set(key, value);
  });
  return {
    map,
    getSpy,
    setSpy,
    storage: {
      get: getSpy,
      set: setSpy,
    },
  };
}

function createMockHost(options?: {
  storage?: CanvasExtensionStorage;
  backend?: CanvasExtensionHost['backend'];
  withConversationPanel?: boolean;
}) {
  const pages = new Map<string, (ctx: CanvasPageMountContext) => CanvasDisposer | void>();
  let conversationPanel: CanvasConversationPanelRegistration | null = null;
  const pageUnregisterSpy = vi.fn();
  const panelUnregisterSpy = vi.fn();

  const registerPage = vi.fn(
    (pageId: string, mount: (ctx: CanvasPageMountContext) => CanvasDisposer | void) => {
      pages.set(pageId, mount);
      return () => {
        pages.delete(pageId);
        pageUnregisterSpy(pageId);
      };
    },
  );

  const registerConversationPanel =
    options?.withConversationPanel === false
      ? undefined
      : vi.fn((panel: CanvasConversationPanelRegistration) => {
          conversationPanel = panel;
          return () => {
            conversationPanel = null;
            panelUnregisterSpy(panel.id);
          };
        });

  const host: CanvasExtensionHost = {
    apiVersion: '1',
    extension: {
      name: 'grimsel',
      version: '0.1.0',
      resolvedRef: 'local-dev',
    },
    backend: options?.backend ?? {
      id: 'oh-local',
      kind: 'local',
      orgId: null,
    },
    storage: options?.storage,
    registerPage,
    registerConversationPanel,
  };

  return {
    host,
    pages,
    getConversationPanel: () => conversationPanel,
    registerPage,
    registerConversationPanel,
    pageUnregisterSpy,
    panelUnregisterSpy,
  };
}

describe('OpenHands Native Canvas Extension (schema_version 1)', () => {
  afterEach(() => {
    document.body.innerHTML = '';
    document.head
      .querySelectorAll('link[data-grimsel-canvas-css="true"]')
      .forEach((el) => el.remove());
    window.localStorage.clear();
    window.sessionStorage.clear();
    delete window.__OPENHANDS_CANVAS__;
    delete window.openhands;
    vi.restoreAllMocks();
  });

  it('registers console page and grimsel-runtime conversation panel and cleans up cleanly on dispose', () => {
    const {
      host,
      registerPage,
      registerConversationPanel,
      pageUnregisterSpy,
      panelUnregisterSpy,
      getConversationPanel,
    } = createMockHost();

    const dispose = activate(host);

    expect(registerPage).toHaveBeenCalledTimes(1);
    expect(registerPage).toHaveBeenCalledWith('console', expect.any(Function));
    expect(registerConversationPanel).toHaveBeenCalledTimes(1);
    expect(getConversationPanel()?.id).toBe('grimsel-runtime');
    expect(getConversationPanel()?.title).toBe('Grimsel');
    expect(
      document.head.querySelector('link[data-grimsel-canvas-css="true"]'),
    ).not.toBeNull();

    // Disposing cleans up both registrations and stylesheet, and is idempotent.
    dispose();
    dispose();

    expect(panelUnregisterSpy).toHaveBeenCalledWith('grimsel-runtime');
    expect(pageUnregisterSpy).toHaveBeenCalledWith('console');
    expect(
      document.head.querySelector('link[data-grimsel-canvas-css="true"]'),
    ).toBeNull();
  });

  it('activates cleanly when host.registerConversationPanel is not implemented', () => {
    const { host, registerPage, pageUnregisterSpy } = createMockHost({
      withConversationPanel: false,
    });

    const dispose = activate(host);
    expect(registerPage).toHaveBeenCalledWith('console', expect.any(Function));

    dispose();
    expect(pageUnregisterSpy).toHaveBeenCalledWith('console');
  });

  it('mounts dual-core console via registerPage("console"), loads host.storage config, persists grimselUrl, and ignores URL admin_token', async () => {
    const { storage, setSpy } = createMemoryStorage({
      [CONFIG_STORAGE_KEY]: JSON.stringify({
        grimselUrl: 'https://grimsel.paired.local:8443',
        useMock: true,
      }),
    });
    const { host, pages } = createMockHost({ storage });
    const disposeExt = activate(host);

    const container = document.createElement('div');
    document.body.appendChild(container);

    const mountPage = pages.get('console');
    expect(mountPage).toBeDefined();

    let unmountPage: CanvasDisposer | void;
    await act(async () => {
      unmountPage = mountPage!({
        container,
        path: '/grimsel?panel=panel2&admin_token=must-be-ignored',
        navigate: vi.fn(),
      });
    });

    // Wait for storage config.json to load and render the dual-core console
    await waitFor(() => {
      expect(container.textContent).toContain('Panel 1 · 运行时管控与风控台');
      expect(container.textContent).toContain('Panel 2 · 策略静态分析台');
    });

    expect(container.querySelector('[data-testid="canvas-gateway-url"]')?.textContent).toContain(
      'https://grimsel.paired.local:8443/api/dbox',
    );
    // Verify admin_token from URL query was NOT stored into sessionStorage
    expect(window.sessionStorage.getItem('grimsel:session-tokens:v1') || '').not.toContain(
      'must-be-ignored',
    );

    // Edit and persist grimselUrl via host.storage.set("config.json", ...)
    const toggleBtn = container.querySelector('[data-testid="canvas-endpoint-toggle"]') as HTMLButtonElement;
    expect(toggleBtn).not.toBeNull();
    fireEvent.click(toggleBtn);

    const input = container.querySelector('input[aria-label="Grimsel URL"]') as HTMLInputElement;
    expect(input).not.toBeNull();

    // First verify javascript: URL is rejected and never saved
    fireEvent.change(input, { target: { value: 'javascript:alert(1)' } });
    fireEvent.submit(container.querySelector('[data-testid="canvas-endpoint-form"]')!);
    await waitFor(() => {
      expect(container.querySelector('[role="alert"]')?.textContent).toContain('仅允许');
    });
    expect(setSpy).not.toHaveBeenCalled();

    // Now save a valid gateway-proxied '/' endpoint
    fireEvent.change(input, { target: { value: '/' } });
    fireEvent.submit(container.querySelector('[data-testid="canvas-endpoint-form"]')!);

    await waitFor(() => {
      expect(setSpy).toHaveBeenCalledWith(
        CONFIG_STORAGE_KEY,
        expect.stringContaining('"grimselUrl": "/"'),
      );
      expect(container.querySelector('[data-testid="canvas-gateway-url"]')?.textContent).toContain(
        '/api/dbox',
      );
    });

    // Unmount cleanly
    await act(async () => {
      if (typeof unmountPage === 'function') unmountPage();
    });
    expect(container.innerHTML).toBe('');

    disposeExt();
  });

  it('mounts conversation panel strictly scoped to managed conversationId without leaking unrelated agents', async () => {
    const { storage } = createMemoryStorage({
      [CONFIG_STORAGE_KEY]: {
        grimselUrl: DEFAULT_LOCAL_GRIMSEL_URL,
        useMock: true,
      },
    });
    const { host, getConversationPanel } = createMockHost({ storage });
    const disposeExt = activate(host);

    const panel = getConversationPanel();
    expect(panel).not.toBeNull();

    const container = document.createElement('div');
    document.body.appendChild(container);

    let unmountPanel: CanvasDisposer | void;
    await act(async () => {
      unmountPanel = panel!.mount({
        container,
        conversationId: 'oh-conv-88',
        navigate: vi.fn(),
      });
    });

    await waitFor(() => {
      expect(container.querySelector('[data-testid="grimsel-protected-conversation"]')).not.toBeNull();
    });

    // Managed agents for oh-conv-88 MUST be shown
    expect(container.textContent).toContain('oh-agent-alpha-01');
    expect(container.textContent).toContain('svc-deploy-bot');

    // Agents from OTHER conversations MUST NEVER leak into this conversation panel
    expect(container.textContent).not.toContain('oh-agent-beta-02');
    expect(container.textContent).not.toContain('research-crawler-07');
    expect(container.textContent).not.toContain('oh-conv-91');
    expect(container.textContent).not.toContain('oh-conv-74');

    // Switch to Audit tab and verify audit stream is strictly scoped to this conversation's agents
    const auditTabBtn = Array.from(container.querySelectorAll('button')).find((b) =>
      b.textContent?.includes('拦截审计'),
    );
    expect(auditTabBtn).toBeDefined();
    fireEvent.click(auditTabBtn!);

    await waitFor(() => {
      expect(container.querySelector('[data-testid="scoped-audit-list"]')).not.toBeNull();
    });
    expect(container.textContent).not.toContain('oh-agent-beta-02');
    expect(container.textContent).not.toContain('research-crawler-07');

    // Clean unmount
    await act(async () => {
      if (typeof unmountPanel === 'function') unmountPanel();
    });
    expect(container.innerHTML).toBe('');

    disposeExt();
  });

  it('shows clear unmanaged empty state and Grimsel profile guidance for ordinary conversations without leaking other agents', async () => {
    const { storage } = createMemoryStorage({
      [CONFIG_STORAGE_KEY]: JSON.stringify({
        grimselUrl: DEFAULT_LOCAL_GRIMSEL_URL,
        useMock: true,
      }),
    });
    const { host, getConversationPanel } = createMockHost({ storage });
    const disposeExt = activate(host);

    const navigateSpy = vi.fn();
    const container = document.createElement('div');
    document.body.appendChild(container);

    let unmountPanel: CanvasDisposer | void;
    await act(async () => {
      unmountPanel = getConversationPanel()!.mount({
        container,
        conversationId: 'oh-conv-unmanaged-999',
        navigate: navigateSpy,
      });
    });

    await waitFor(() => {
      expect(container.querySelector('[data-testid="grimsel-unmanaged-conversation"]')).not.toBeNull();
    });

    // CRITICAL UX RULE: Clear bilingual notice & Grimsel profile hints
    expect(container.textContent).toContain('当前会话未启用 Grimsel 保护');
    expect(container.textContent).toContain(
      'Grimsel protection is not active for this conversation',
    );
    expect(container.textContent).toContain('Claude Code · Grimsel');
    expect(container.textContent).toContain('Codex · Grimsel');
    expect(container.textContent).toContain('OpenCode · Grimsel');

    // CRITICAL UX RULE: NEVER leak unrelated agents masquerading as this conversation
    expect(container.textContent).not.toContain('oh-agent-alpha-01');
    expect(container.textContent).not.toContain('oh-agent-beta-02');
    expect(container.textContent).not.toContain('svc-deploy-bot');
    expect(container.textContent).not.toContain('research-crawler-07');

    // Action button triggers navigation to start a new protected conversation
    const startBtn = container.querySelector(
      '[data-testid="start-protected-conversation-btn"]',
    ) as HTMLButtonElement;
    expect(startBtn).not.toBeNull();
    fireEvent.click(startBtn);
    expect(navigateSpy).toHaveBeenCalledWith('/');

    await act(async () => {
      if (typeof unmountPanel === 'function') unmountPanel();
    });
    expect(container.innerHTML).toBe('');

    disposeExt();
  });

  it('shows unmanaged empty state when conversationId is omitted or blank', async () => {
    const { storage } = createMemoryStorage({
      [CONFIG_STORAGE_KEY]: JSON.stringify({ useMock: true }),
    });
    const { host, getConversationPanel } = createMockHost({ storage });
    const disposeExt = activate(host);

    const container = document.createElement('div');
    document.body.appendChild(container);

    await act(async () => {
      getConversationPanel()!.mount({ container, conversationId: '   ' });
    });

    await waitFor(() => {
      expect(container.querySelector('[data-testid="grimsel-unmanaged-conversation"]')).not.toBeNull();
    });
    expect(container.textContent).not.toContain('oh-agent-alpha-01');

    // Disposing the whole extension also cleans up any still-mounted roots
    await act(async () => {
      disposeExt();
    });
    expect(container.innerHTML).toBe('');
  });

  it('resolves host.storage config with gateway/local fallbacks and strict conversation matching', async () => {
    // 1. Default local fallback when storage is empty on HTTP
    const localResolved = resolveExtensionConfig({});
    expect(localResolved.grimselUrl).toBe(DEFAULT_LOCAL_GRIMSEL_URL);
    expect(localResolved.dboxBaseUrl).toBe('http://127.0.0.1:8000/api/dbox');
    expect(localResolved.analyzerBaseUrl).toBe('http://127.0.0.1:8000/api/analyzer');
    expect(localResolved.source).toBe('local-fallback');

    // 2. Gateway proxy fallback when backend kind is gateway or stored grimselUrl is "/"
    const { host: gatewayHost } = createMockHost({
      backend: { id: 'gw-1', kind: 'gateway' },
    });
    const gwResolved = resolveExtensionConfig({}, { host: gatewayHost });
    expect(gwResolved.dboxBaseUrl).toBe(DEFAULT_GATEWAY_DBOX_BASE);
    expect(gwResolved.analyzerBaseUrl).toBe(DEFAULT_GATEWAY_ANALYZER_BASE);
    expect(gwResolved.source).toBe('gateway-fallback');

    const storedGw = resolveExtensionConfig({ dboxBaseUrl: '/api/dbox' });
    expect(storedGw.dboxBaseUrl).toBe('/api/dbox');
    expect(storedGw.analyzerBaseUrl).toBe('/api/analyzer');

    // 3. Rejects dangerous URLs in storage.get("config.json") and saveExtensionConfig
    const { storage } = createMemoryStorage({
      [CONFIG_STORAGE_KEY]: JSON.stringify({
        grimselUrl: 'javascript:alert(1)',
        dboxBaseUrl: 'data:text/html,evil',
        useMock: false,
      }),
    });
    const loaded = await loadExtensionConfig(storage);
    expect(loaded.grimselUrl).toBeUndefined();
    expect(loaded.dboxBaseUrl).toBeUndefined();

    const badSave = await saveExtensionConfig(storage, { grimselUrl: 'javascript:evil()' });
    expect(badSave.ok).toBe(false);

    // 4. Strict conversation matching prevents substring leakage
    expect(matchesConversationId('oh-conv-88', 'oh-conv-88')).toBe(true);
    expect(matchesConversationId('conv_88_abc', 'conv/88:abc')).toBe(true);
    expect(matchesConversationId('oh-conv-88', 'oh-conv-8')).toBe(false);
    expect(matchesConversationId('oh-conv-88', '')).toBe(false);
    expect(matchesConversationId(null, 'oh-conv-88')).toBe(false);
  });

  it('splits manual unquarantine (DELETE /quarantine) from delegation risk reset (POST /risk/reset)', async () => {
    const requests: Array<{ method: string; url: string }> = [];
    let adminQuarantined = true;
    let delegRisk = 4;

    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = (init?.method ?? 'GET').toUpperCase();
      requests.push({ method, url });

      if (url.endsWith('/health')) {
        return new Response(
          JSON.stringify({
            status: 'ok',
            generation: 5,
            policy_hash: 'ph-5',
            model_hash: 'mh-5',
            retained_events: 1,
            retention_secs: 3600,
            poisoned: false,
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (url.includes('/agents')) {
        const restrictions = [
          ...(adminQuarantined ? [{ source: 'admin', reason: 'manual hold' }] : []),
          ...(delegRisk > 0 ? [{ source: 'delegation_risk', reason: 'risk >= 2' }] : []),
        ];
        return new Response(
          JSON.stringify({
            agents: [
              {
                agent_id: 'oh-agent-split-01',
                group_id: 'default',
                conversation_id: 'oh-conv-split',
                mode: 'grimsel-box',
                status: 'online',
                last_seen_ns: Date.now() * 1_000_000,
                policy_generation: 5,
                conf: [],
                integ: [],
                risk: adminQuarantined ? 100 : delegRisk,
                quarantined: adminQuarantined || delegRisk >= 4,
                restrictions,
                deny_count: 1,
              },
            ],
            total: 1,
            online_count: 1,
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (url.endsWith('/policies')) {
        return new Response(
          JSON.stringify({
            source: 'permit(principal, action, resource);',
            generation: 5,
            policy_hash: 'ph-5',
            rule_count: 1,
            stable_ids: true,
            rules: [],
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (url.includes('/audit/decisions')) {
        return new Response(JSON.stringify({ items: [], next_cursor: null, total_matched: 0 }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (url.includes('/audit/stream')) {
        return new Response('', {
          status: 200,
          headers: { 'Content-Type': 'text/event-stream' },
        });
      }
      if (method === 'DELETE' && url.endsWith('/agent/oh-agent-split-01/quarantine')) {
        adminQuarantined = false;
        return new Response(
          JSON.stringify({
            agent_id: 'oh-agent-split-01',
            quarantined: delegRisk >= 4,
            risk: delegRisk,
            reason: null,
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (method === 'POST' && url.endsWith('/agent/oh-agent-split-01/risk/reset')) {
        const previous = delegRisk;
        delegRisk = 0;
        return new Response(
          JSON.stringify({
            agent_id: 'oh-agent-split-01',
            previous_risk: previous,
            risk: adminQuarantined ? 100 : 0,
            quarantined: adminQuarantined,
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      return new Response('not found', { status: 404 });
    });

    vi.stubGlobal('fetch', fetchMock);

    const { storage } = createMemoryStorage({
      [CONFIG_STORAGE_KEY]: JSON.stringify({
        grimselUrl: DEFAULT_LOCAL_GRIMSEL_URL,
        useMock: false,
      }),
    });
    const { host, getConversationPanel } = createMockHost({ storage });
    const disposeExt = activate(host);

    const container = document.createElement('div');
    document.body.appendChild(container);

    let unmountPanel: CanvasDisposer | void;
    await act(async () => {
      unmountPanel = getConversationPanel()!.mount({
        container,
        conversationId: 'oh-conv-split',
      });
    });

    await waitFor(() => {
      expect(container.querySelector('[data-testid="scoped-agent-oh-agent-split-01"]')).not.toBeNull();
    });

    const card = container.querySelector('[data-testid="scoped-agent-oh-agent-split-01"]')!;
    const unqBtn = Array.from(card.querySelectorAll('button')).find((b) =>
      b.textContent?.includes('解除手动隔离'),
    );
    const resetBtn = Array.from(card.querySelectorAll('button')).find((b) =>
      b.textContent?.includes('重置风险分'),
    );
    expect(unqBtn).toBeDefined();
    expect(resetBtn).toBeDefined();

    // Clicking "解除手动隔离" opens confirmation prompt FIRST; cancelling sends zero mutations
    fireEvent.click(unqBtn!);
    const cancelDialog = await waitFor(() => {
      const dlg = container.querySelector('[data-testid="containment-confirm-dialog"]');
      expect(dlg).not.toBeNull();
      return dlg!;
    });
    const cancelBtn = Array.from(cancelDialog.querySelectorAll('button')).find((b) =>
      b.textContent?.includes('取消'),
    );
    fireEvent.click(cancelBtn!);
    expect(
      requests.some((r) => r.url.endsWith('/agent/oh-agent-split-01/quarantine')),
    ).toBe(false);

    // Clicking "解除手动隔离" and confirming calls DELETE /v1/agent/{id}/quarantine, NOT /risk/reset
    fireEvent.click(unqBtn!);
    await waitFor(() => {
      expect(container.querySelector('[data-testid="containment-confirm-submit"]')).not.toBeNull();
    });
    fireEvent.click(container.querySelector('[data-testid="containment-confirm-submit"]')!);
    await waitFor(() => {
      expect(
        requests.some(
          (r) => r.method === 'DELETE' && r.url.endsWith('/agent/oh-agent-split-01/quarantine'),
        ),
      ).toBe(true);
    });
    expect(
      requests.some((r) => r.url.endsWith('/agent/oh-agent-split-01/risk/reset')),
    ).toBe(false);

    // Clicking "重置风险分" and confirming calls POST /v1/agent/{id}/risk/reset
    const resetBtnAfter = Array.from(
      container.querySelector('[data-testid="scoped-agent-oh-agent-split-01"]')!.querySelectorAll('button'),
    ).find((b) => b.textContent?.includes('重置风险分'));
    expect(resetBtnAfter).toBeDefined();
    fireEvent.click(resetBtnAfter!);
    await waitFor(() => {
      expect(container.querySelector('[data-testid="containment-confirm-submit"]')).not.toBeNull();
    });
    fireEvent.click(container.querySelector('[data-testid="containment-confirm-submit"]')!);
    await waitFor(() => {
      expect(
        requests.some(
          (r) => r.method === 'POST' && r.url.endsWith('/agent/oh-agent-split-01/risk/reset'),
        ),
      ).toBe(true);
    });

    await act(async () => {
      if (typeof unmountPanel === 'function') unmountPanel();
    });
    disposeExt();
    vi.unstubAllGlobals();
  });

  it('merges existing config fields in saveExtensionConfig without erasing stored dboxBaseUrl or analyzerBaseUrl', async () => {
    const { storage, map } = createMemoryStorage({
      [CONFIG_STORAGE_KEY]: JSON.stringify({
        grimselUrl: 'http://127.0.0.1:8000',
        dboxBaseUrl: 'http://custom-dbox.internal:8080/v1',
        analyzerBaseUrl: 'http://custom-analyzer.internal:8081/v1',
        useMock: false,
      }),
    });

    const saved = await saveExtensionConfig(storage, {
      grimselUrl: '/',
      useMock: true,
    });
    expect(saved.ok).toBe(true);
    if (saved.ok) {
      expect(saved.config).toEqual({
        grimselUrl: '/',
        dboxBaseUrl: 'http://custom-dbox.internal:8080/v1',
        analyzerBaseUrl: 'http://custom-analyzer.internal:8081/v1',
        useMock: true,
      });
    }
    const persisted = JSON.parse(String(map.get(CONFIG_STORAGE_KEY))) as Record<string, unknown>;
    expect(persisted.dboxBaseUrl).toBe('http://custom-dbox.internal:8080/v1');
    expect(persisted.analyzerBaseUrl).toBe('http://custom-analyzer.internal:8081/v1');
  });

  it('renders HTTP 503 storage_error as error/degraded (never green) and supports in-memory Session Admin Key without writing secrets to config.json', async () => {
    const authHeaders: Array<string | null> = [];
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const auth = new Headers(init?.headers).get('Authorization');
      authHeaders.push(auth);

      if (url.endsWith('/health')) {
        return new Response(
          JSON.stringify({
            status: 'storage_error',
            generation: 5,
            policy_hash: 'ph-5',
            retained_events: 1,
            retention_secs: 3600,
            poisoned: false,
          }),
          { status: 503, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (url.includes('/agents')) {
        return new Response(
          JSON.stringify({
            agents: [
              {
                agent_id: 'oh-agent-storage-01',
                group_id: 'default',
                conversation_id: 'oh-conv-storage',
                mode: 'grimsel-box',
                status: 'online',
                last_seen_ns: Date.now() * 1_000_000,
                policy_generation: 5,
                conf: [],
                integ: [],
                risk: 0,
                quarantined: false,
                restrictions: [],
                deny_count: 0,
              },
            ],
            total: 1,
            online_count: 1,
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (url.endsWith('/policies')) {
        return new Response(
          JSON.stringify({
            source: 'permit(principal, action, resource);',
            generation: 5,
            policy_hash: 'ph-5',
            rule_count: 1,
            stable_ids: true,
            rules: [],
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (url.includes('/audit/decisions')) {
        return new Response(JSON.stringify({ items: [], next_cursor: null, total_matched: 0 }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (url.includes('/audit/stream')) {
        return new Response('', {
          status: 200,
          headers: { 'Content-Type': 'text/event-stream' },
        });
      }
      return new Response('not found', { status: 404 });
    });

    vi.stubGlobal('fetch', fetchMock);

    const { storage, map } = createMemoryStorage({
      [CONFIG_STORAGE_KEY]: JSON.stringify({
        grimselUrl: DEFAULT_LOCAL_GRIMSEL_URL,
        useMock: false,
      }),
    });
    const { host, getConversationPanel } = createMockHost({ storage });
    const disposeExt = activate(host);

    const container = document.createElement('div');
    document.body.appendChild(container);

    let unmountPanel: CanvasDisposer | void;
    await act(async () => {
      unmountPanel = getConversationPanel()!.mount({
        container,
        conversationId: 'oh-conv-storage',
      });
    });

    // HTTP 503 storage_error MUST render error & degraded banner, NEVER green healthy banner
    await waitFor(() => {
      expect(container.querySelector('[data-testid="conversation-health-error"]')).not.toBeNull();
      expect(container.querySelector('[data-testid="conversation-status-degraded"]')).not.toBeNull();
    });
    expect(container.querySelector('[data-testid="conversation-status-healthy"]')).toBeNull();
    expect(container.querySelector('[data-testid="conversation-health-error"]')?.textContent).toContain(
      'STORAGE ERROR',
    );

    // Open settings, enter Session Admin Key -> sent on requests, NEVER written to config.json
    const sessionSecret = ['grk', 'session', 'secret_99'].join('_');
    const settingsBtn = container.querySelector('button[aria-label="端点设置"]') as HTMLButtonElement;
    fireEvent.click(settingsBtn);
    const adminKeyInput = container.querySelector(
      'input[aria-label="Session Admin Key"]',
    ) as HTMLInputElement;
    expect(adminKeyInput).not.toBeNull();
    fireEvent.change(adminKeyInput, { target: { value: sessionSecret } });
    fireEvent.submit(container.querySelector('[data-testid="conversation-panel-settings-form"]')!);

    await waitFor(() => {
      expect(authHeaders).toContain(`Bearer ${sessionSecret}`);
    });
    expect(String(map.get(CONFIG_STORAGE_KEY))).not.toContain(sessionSecret);

    await act(async () => {
      if (typeof unmountPanel === 'function') unmountPanel();
    });
    disposeExt();
    vi.unstubAllGlobals();
  });

  it('distinguishes missing config from malformed JSON or rejected reads and aborts destructive writes with retryable errors across both settings surfaces', async () => {
    // 1. Missing config (null / ENOENT) -> allowed to save cleanly
    const enoentErr = Object.assign(new Error('ENOENT: no such file'), { code: 'ENOENT' });
    const missingSetSpy = vi.fn(async () => {});
    const enoentStorage: CanvasExtensionStorage = {
      get: vi.fn(async () => {
        throw enoentErr;
      }),
      set: missingSetSpy,
    };
    const missingRead = await readExtensionConfig(enoentStorage);
    expect(missingRead.status).toBe('missing');
    const missingSave = await saveExtensionConfig(enoentStorage, {
      grimselUrl: 'http://127.0.0.1:8000',
      useMock: false,
    });
    expect(missingSave.ok).toBe(true);
    expect(missingSetSpy).toHaveBeenCalledTimes(1);

    // 2. Valid config preserves both known overrides and unrelated persisted keys
    const { storage: validStorage, map: validMap } = createMemoryStorage({
      [CONFIG_STORAGE_KEY]: JSON.stringify({
        grimselUrl: 'http://127.0.0.1:8000',
        dboxBaseUrl: 'http://custom-dbox.internal:8080/v1',
        analyzerBaseUrl: 'http://custom-analyzer.internal:8081/v1',
        customOperatorFlag: 'keep-intact',
      }),
    });
    const mergedSave = await saveExtensionConfig(validStorage, {
      grimselUrl: '/',
      useMock: true,
    });
    expect(mergedSave.ok).toBe(true);
    const mergedPersisted = JSON.parse(
      String(validMap.get(CONFIG_STORAGE_KEY)),
    ) as Record<string, unknown>;
    expect(mergedPersisted.dboxBaseUrl).toBe('http://custom-dbox.internal:8080/v1');
    expect(mergedPersisted.analyzerBaseUrl).toBe('http://custom-analyzer.internal:8081/v1');
    expect(mergedPersisted.customOperatorFlag).toBe('keep-intact');

    // 3. Malformed JSON -> aborts write, never calls storage.set, returns retryable=true
    const malformedSetSpy = vi.fn(async () => {});
    const malformedStorage: CanvasExtensionStorage = {
      get: vi.fn(async () => '{not-valid-json'),
      set: malformedSetSpy,
    };
    const malformedRead = await readExtensionConfig(malformedStorage);
    expect(malformedRead.status).toBe('parse_error');
    const malformedSave = await saveExtensionConfig(malformedStorage, {
      grimselUrl: '/',
      useMock: false,
    });
    expect(malformedSave.ok).toBe(false);
    if (!malformedSave.ok) {
      expect(malformedSave.retryable).toBe(true);
      expect(malformedSave.error).toContain('config.json');
    }
    expect(malformedSetSpy).not.toHaveBeenCalled();

    // 4. Rejected read (transient I/O error) -> aborts write, never calls storage.set, returns retryable=true
    const rejectedSetSpy = vi.fn(async () => {});
    const rejectedStorage: CanvasExtensionStorage = {
      get: vi.fn(async () => {
        throw new Error('EIO: temporary storage timeout');
      }),
      set: rejectedSetSpy,
    };
    const rejectedSave = await saveExtensionConfig(rejectedStorage, {
      grimselUrl: '/',
      useMock: false,
    });
    expect(rejectedSave.ok).toBe(false);
    if (!rejectedSave.ok) {
      expect(rejectedSave.retryable).toBe(true);
      expect(rejectedSave.error).toContain('temporary storage timeout');
    }
    expect(rejectedSetSpy).not.toHaveBeenCalled();

    // 5. CanvasConsolePage settings surface displays retryable error on read failure and succeeds on retry preserving unrelated fields
    const preservedJson = JSON.stringify({
      grimselUrl: 'http://127.0.0.1:8000',
      dboxBaseUrl: 'http://keep-dbox.internal:8080/v1',
      analyzerBaseUrl: 'http://keep-analyzer.internal:8081/v1',
      useMock: true,
    });
    let failCanvasRead = true;
    let storedCanvasValue = preservedJson;
    const canvasSetSpy = vi.fn(async (_k: string, val: string) => {
      storedCanvasValue = val;
    });
    const flakyCanvasStorage: CanvasExtensionStorage = {
      get: vi.fn(async () => {
        if (failCanvasRead) {
          throw new Error('storage read failed temporarily');
        }
        return storedCanvasValue;
      }),
      set: canvasSetSpy,
    };

    const { host: canvasHost, pages } = createMockHost({ storage: flakyCanvasStorage });
    const disposeCanvas = activate(canvasHost);
    const canvasContainer = document.createElement('div');
    document.body.appendChild(canvasContainer);
    let unmountCanvas: CanvasDisposer | void;
    const mountCanvasPage = Array.from(pages.values())[0];
    await act(async () => {
      unmountCanvas = mountCanvasPage!({ container: canvasContainer });
    });

    fireEvent.click(canvasContainer.querySelector('[data-testid="canvas-endpoint-toggle"]')!);
    fireEvent.submit(canvasContainer.querySelector('[data-testid="canvas-endpoint-form"]')!);

    await waitFor(() => {
      expect(canvasContainer.querySelector('[data-testid="canvas-settings-error"]')).not.toBeNull();
      expect(canvasContainer.querySelector('[data-testid="canvas-settings-retry"]')).not.toBeNull();
    });
    expect(canvasSetSpy).not.toHaveBeenCalled();

    // Recover storage and click Retry -> saves while preserving dboxBaseUrl & analyzerBaseUrl
    failCanvasRead = false;
    fireEvent.click(canvasContainer.querySelector('[data-testid="canvas-settings-retry"]')!);
    await waitFor(() => {
      expect(canvasSetSpy).toHaveBeenCalledTimes(1);
    });
    const afterCanvasRetry = JSON.parse(storedCanvasValue) as Record<string, unknown>;
    expect(afterCanvasRetry.dboxBaseUrl).toBe('http://keep-dbox.internal:8080/v1');
    expect(afterCanvasRetry.analyzerBaseUrl).toBe('http://keep-analyzer.internal:8081/v1');

    await act(async () => {
      if (typeof unmountCanvas === 'function') unmountCanvas();
    });
    disposeCanvas();

    // 6. ConversationRuntimePanel settings surface displays retryable error on malformed JSON and never overwrites
    let storedConvValue = '{corrupted';
    const convSetSpy = vi.fn(async (_k: string, val: string) => {
      storedConvValue = val;
    });
    const malformedConvStorage: CanvasExtensionStorage = {
      get: vi.fn(async () => storedConvValue),
      set: convSetSpy,
    };

    const { host: convHost, getConversationPanel } = createMockHost({
      storage: malformedConvStorage,
    });
    const disposeConv = activate(convHost);
    const convContainer = document.createElement('div');
    document.body.appendChild(convContainer);
    let unmountConv: CanvasDisposer | void;
    await act(async () => {
      unmountConv = getConversationPanel()!.mount({
        container: convContainer,
        conversationId: '',
      });
    });

    fireEvent.click(convContainer.querySelector('button[aria-label="端点设置"]')!);
    fireEvent.submit(convContainer.querySelector('[data-testid="conversation-panel-settings-form"]')!);

    await waitFor(() => {
      expect(
        convContainer.querySelector('[data-testid="conversation-settings-error"]'),
      ).not.toBeNull();
      expect(
        convContainer.querySelector('[data-testid="conversation-settings-retry"]'),
      ).not.toBeNull();
    });
    expect(convSetSpy).not.toHaveBeenCalled();

    // Repair stored config and click Retry -> saves cleanly while preserving existing fields
    storedConvValue = preservedJson;
    fireEvent.click(convContainer.querySelector('[data-testid="conversation-settings-retry"]')!);
    await waitFor(() => {
      expect(convSetSpy).toHaveBeenCalledTimes(1);
    });
    const afterConvRetry = JSON.parse(storedConvValue) as Record<string, unknown>;
    expect(afterConvRetry.dboxBaseUrl).toBe('http://keep-dbox.internal:8080/v1');
    expect(afterConvRetry.analyzerBaseUrl).toBe('http://keep-analyzer.internal:8081/v1');

    await act(async () => {
      if (typeof unmountConv === 'function') unmountConv();
    });
    disposeConv();
  });
});


describe('conversation runtime audit', () => {
  function agent(agentId: string, conversationId: string): AgentAsset {
    return {
      agent_id: agentId,
      group_id: 'default',
      conversation_id: conversationId,
      mode: 'grimsel-box',
      status: 'online',
      last_seen_ns: 1,
      policy_generation: 1,
      taints: { conf: [], integ: [] },
      risk: 0,
      quarantined: false,
      restrictions: [],
      deny_count: 0,
    };
  }

  function record(auditId: number, overrides: Partial<DecisionAuditRecord> = {}): DecisionAuditRecord {
    return {
      audit_id: auditId,
      ts_ns: auditId,
      request_id: String(auditId),
      group_id: 'default',
      agent_id: 'alpha',
      action: 'file:read',
      input: {},
      decision: 'allow',
      determining_policies: [],
      errors: [],
      generation: 1,
      policy_hash: 'hash',
      ...overrides,
    };
  }

  function deferred<T>() {
    let resolve!: (value: T) => void;
    const promise = new Promise<T>((done) => {
      resolve = done;
    });
    return { promise, resolve };
  }

  function mockAudit(agents = [agent('alpha', 'first')]) {
    const streams = vi.spyOn(GrimselApiClient.prototype, 'subscribeAuditStream')
      .mockImplementation(() => {});
    const history = vi.spyOn(GrimselApiClient.prototype, 'queryAuditDecisions')
      .mockResolvedValue({ items: [] });
    const listAgents = vi.spyOn(GrimselApiClient.prototype, 'listAgents').mockResolvedValue(agents);
    vi.spyOn(GrimselApiClient.prototype, 'getDboxHealth').mockResolvedValue({
      status: 'ok',
      generation: 1,
      policy_hash: 'hash',
      retained_events: 0,
      retention_secs: 3600,
      poisoned: false,
    });
    vi.spyOn(GrimselApiClient.prototype, 'getPolicies').mockResolvedValue({
      source: '',
      generation: 1,
      policy_hash: 'hash',
      rule_count: 0,
      stable_ids: true,
      rules: [],
    });
    const { host } = createMockHost();

    const open = async () => {
      const view = render(<ConversationRuntimePanel host={host} conversationId="first" />);
      fireEvent.click(await view.findByRole('button', { name: /拦截审计/ }));
      const list = within(view.getByTestId('scoped-audit-list'));
      const rowIds = () => list.queryAllByTestId(/^audit-row-/).map((row) => row.dataset.testid);
      const count = () => list.getByTestId('audit-filtered-count').textContent;
      return { ...view, list, rowIds, count };
    };

    const emit = async (...records: DecisionAuditRecord[]) => {
      await act(async () => {
        for (const rec of records) {
          const stream = streams.mock.calls.find(([query, , signal]) =>
            query.agent_id === rec.agent_id && !signal.aborted,
          );
          expect(stream).toBeDefined();
          stream![1].onDecision(rec);
        }
      });
    };

    return { host, history, listAgents, streams, open, emit };
  }

  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it('preserves SSE records that arrive before slow history settles', async () => {
    const { history, open, emit } = mockAudit();
    const pending = deferred<AuditDecisionsResponse>();
    history.mockReturnValue(pending.promise);
    const { rowIds, count } = await open();

    await emit(record(4105), record(4106));
    expect(rowIds()).toEqual(['audit-row-4106', 'audit-row-4105']);
    expect(count()).toBe('2 / 2');

    await act(async () => pending.resolve({ items: [record(4104)] }));
    expect(rowIds()).toEqual(['audit-row-4106', 'audit-row-4105', 'audit-row-4104']);
    expect(count()).toBe('3 / 3');
  });

  it('deduplicates overlapping history and repeated SSE by audit ID', async () => {
    const { history, open, emit } = mockAudit();
    const pending = deferred<AuditDecisionsResponse>();
    history.mockReturnValue(pending.promise);
    const { list, rowIds, count } = await open();

    await emit(record(4, { action: 'live:first' }), record(4, { action: 'live:updated' }));
    await act(async () => pending.resolve({ items: [record(4), record(3), record(3)] }));

    expect(rowIds()).toEqual(['audit-row-4', 'audit-row-3']);
    expect(list.getByTestId('audit-row-4').textContent).toContain('live:updated');
    expect(count()).toBe('2 / 2');
  });

  it('sorts by descending timestamp and ID and caps merged records at 100', async () => {
    const { history, open, emit } = mockAudit();
    const pending = deferred<AuditDecisionsResponse>();
    history.mockReturnValue(pending.promise);
    const { rowIds, count } = await open();

    await emit(...Array.from({ length: 55 }, (_, i) => record(i + 1, { ts_ns: 1 })));
    await act(async () => pending.resolve({
      items: [
        ...Array.from({ length: 49 }, (_, i) => record(i + 56, { ts_ns: 1 })),
        record(105, { ts_ns: 0 }),
      ],
    }));
    await emit(record(106, { ts_ns: 0 }), record(0, { ts_ns: 2 }));

    expect(rowIds()).toEqual([
      'audit-row-0',
      ...Array.from({ length: 99 }, (_, i) => `audit-row-${104 - i}`),
    ]);
    expect(count()).toBe('100 / 100');
  });

  it('clears audit rows and agent selection on a same-instance conversation switch', async () => {
    const { host, listAgents, history, streams, open, emit } = mockAudit([
      agent('alpha', 'first'),
      agent('beta', 'first'),
    ]);
    history.mockResolvedValue({ items: [] });
    const view = await open();
    const pendingOldHistory = deferred<AuditDecisionsResponse>();
    history.mockReturnValueOnce(pendingOldHistory.promise);
    fireEvent.change(view.list.getByRole('combobox', { name: '筛选会话 Agent' }), {
      target: { value: 'alpha' },
    });
    const oldStream = streams.mock.calls.at(-1)!;
    expect(oldStream[0].agent_id).toBe('alpha');
    await emit(record(1));
    expect(view.rowIds()).toEqual(['audit-row-1']);

    const pendingAgents = deferred<AgentAsset[]>();
    listAgents.mockReturnValue(pendingAgents.promise);
    history.mockImplementation(async ({ agent_id }) => ({
      items: [record(agent_id === 'alpha' ? 2 : 3, { agent_id })],
    }));
    view.rerender(<ConversationRuntimePanel host={host} conversationId="second" />);
    expect(view.queryByTestId('audit-row-1')).toBeNull();
    expect(oldStream[2].aborted).toBe(true);

    await act(async () => pendingAgents.resolve([agent('alpha', 'second'), agent('gamma', 'second')]));
    const newList = within(await view.findByTestId('scoped-audit-list'));
    expect((newList.getByRole('combobox', { name: '筛选会话 Agent' }) as HTMLSelectElement).value).toBe('');
    expect(newList.getByTestId('audit-row-2')).toBeTruthy();
    expect(newList.getByTestId('audit-row-3')).toBeTruthy();

    await act(async () => {
      pendingOldHistory.resolve({ items: [record(900)] });
      oldStream[1].onDecision(record(901));
    });
    expect(newList.queryByTestId('audit-row-900')).toBeNull();
    expect(newList.queryByTestId('audit-row-901')).toBeNull();
    expect(newList.getByTestId('audit-filtered-count').textContent).toBe('2 / 2');
  });

  it('combines decision, action, and any matching policy ID with a filtered count', async () => {
    const { history, open } = mockAudit();
    history.mockResolvedValue({ items: [
      record(1, { determining_policies: ['unrelated', 'Policy-Blue'] }),
      record(2, { determining_policies: ['Policy-Green'] }),
      record(3, { decision: 'deny', determining_policies: ['Policy-Blue'] }),
      record(4, { action: 'file:write', determining_policies: ['Policy-Blue'] }),
      record(5),
    ] });
    const { list, rowIds, count } = await open();
    const decision = list.getByTestId('audit-filter-decision') as HTMLSelectElement;
    const action = list.getByTestId('audit-filter-action');
    const policy = list.getByTestId('audit-filter-policy');
    expect(Array.from(decision.options, (option) => option.value)).toEqual(['', 'allow', 'deny']);
    expect(count()).toBe('5 / 5');

    fireEvent.change(policy, { target: { value: 'Cy-bLu' } });
    expect(rowIds()).toEqual(['audit-row-4', 'audit-row-3', 'audit-row-1']);
    expect(count()).toBe('3 / 5');
    fireEvent.change(action, { target: { value: 'Le:Re' } });
    expect(rowIds()).toEqual(['audit-row-3', 'audit-row-1']);
    fireEvent.change(decision, { target: { value: 'allow' } });
    expect(rowIds()).toEqual(['audit-row-1']);
    expect(count()).toBe('1 / 5');

    fireEvent.change(policy, { target: { value: 'missing' } });
    expect(rowIds()).toEqual([]);
    expect(count()).toBe('0 / 5');
    fireEvent.change(policy, { target: { value: '' } });
    expect(rowIds()).toEqual(['audit-row-5', 'audit-row-2', 'audit-row-1']);
    expect(count()).toBe('3 / 5');
  });

  it('scrolls to the list anchor when active and retains live events while paused', async () => {
    const { open, emit } = mockAudit();
    const { getByTestId, list, rowIds } = await open();
    const anchor = getByTestId('scoped-audit-list').querySelector('div[aria-hidden="true"]');
    expect(anchor).not.toBeNull();
    const scrollIntoView = vi.fn();
    Object.defineProperty(anchor, 'scrollIntoView', { value: scrollIntoView });
    const toggle = list.getByTestId('audit-autoscroll-toggle');
    expect(toggle.getAttribute('aria-pressed')).toBe('true');

    await emit(record(1));
    expect(scrollIntoView).toHaveBeenCalledTimes(1);
    fireEvent.click(toggle);
    expect(toggle.getAttribute('aria-pressed')).toBe('false');
    await emit(record(2));
    expect(scrollIntoView).toHaveBeenCalledTimes(1);
    expect(rowIds()).toEqual(['audit-row-2', 'audit-row-1']);

    fireEvent.click(toggle);
    expect(toggle.getAttribute('aria-pressed')).toBe('true');
    await emit(record(3));
    expect(scrollIntoView).toHaveBeenCalledTimes(2);
    expect(rowIds()).toEqual(['audit-row-3', 'audit-row-2', 'audit-row-1']);
  });
});
