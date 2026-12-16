import { act, fireEvent, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  activate,
  CONFIG_STORAGE_KEY,
  DEFAULT_GATEWAY_ANALYZER_BASE,
  DEFAULT_GATEWAY_DBOX_BASE,
  DEFAULT_LOCAL_GRIMSEL_URL,
  loadExtensionConfig,
  matchesConversationId,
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
});
