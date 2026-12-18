import type { HostContext } from '@grimsel-web/types/api';
import { isSameEffectiveOrigin, validateHttpUrl } from '@grimsel-web/lib/urlValidation';

export interface OpenHandsCanvasBridge {
  conversationId?: string;
  conversation_id?: string;
  /** Trusted origin of the embedding OpenHands host window for strict postMessage verification. */
  hostOrigin?: string;
  settings?: {
    grimselUrl?: string;
    analyzerUrl?: string;
    adminKey?: string;
    adminToken?: string;
    analyzerApiToken?: string;
    useMock?: boolean;
  };
  grimselUrl?: string;
  adminKey?: string;
  adminToken?: string;
  analyzerApiToken?: string;
  onContextChange?: (cb: (ctx: Partial<OpenHandsHostState>) => void) => () => void;
}

export interface OpenHandsHostState {
  embedded: boolean;
  conversationId?: string;
  grimselUrl: string;
  dboxBaseUrl: string;
  analyzerBaseUrl: string;
  adminKey?: string;
  adminToken?: string;
  analyzerApiToken?: string;
  initialPanel: 'panel1' | 'panel2';
  defaultMock?: boolean;
  trustedHostOrigin: string | null;
}

declare global {
  interface Window {
    __OPENHANDS_CANVAS__?: OpenHandsCanvasBridge;
    openhands?: OpenHandsCanvasBridge;
  }
}

const DEFAULT_EMBEDDED_GRIMSEL_URL = 'http://127.0.0.1:8000';

function normalizeGatewayBase(grimselUrl: string, suffix: 'dbox' | 'analyzer'): string {
  if (!grimselUrl) {
    return `/api/${suffix}`;
  }
  const checked = validateHttpUrl(grimselUrl);
  if (!checked.valid) {
    return `/api/${suffix}`;
  }
  const clean = checked.normalized === '/' ? '' : checked.normalized;
  return `${clean}/api/${suffix}`;
}

function sanitizeOptionalUrl(raw: string | null | undefined): string | null {
  if (!raw) return null;
  const checked = validateHttpUrl(raw);
  return checked.valid ? checked.normalized : null;
}

/**
 * Resolves the single trusted parent origin from host bridge or document.referrer.
 * Never falls back to wildcard '*' for postMessage communication.
 */
export function resolveTrustedHostOrigin(
  win: Window | undefined = typeof window !== 'undefined' ? window : undefined,
  doc: Document | undefined = typeof document !== 'undefined' ? document : undefined,
): string | null {
  const bridge = win?.__OPENHANDS_CANVAS__ || win?.openhands;
  if (bridge?.hostOrigin) {
    const checked = validateHttpUrl(bridge.hostOrigin);
    if (checked.valid && (checked.normalized.startsWith('http://') || checked.normalized.startsWith('https://'))) {
      return new URL(checked.normalized).origin;
    }
  }

  if (doc?.referrer) {
    const checked = validateHttpUrl(doc.referrer);
    if (
      checked.valid &&
      (checked.normalized.startsWith('http://') || checked.normalized.startsWith('https://'))
    ) {
      return new URL(checked.normalized).origin;
    }
  }

  // Safe same-origin fallback when parent strips Referrer-Policy (cross-origin access throws SecurityError).
  if (win && win.parent && win.parent !== win) {
    try {
      const parentOrigin = win.parent.location.origin;
      if (parentOrigin && parentOrigin !== 'null') {
        const checked = validateHttpUrl(parentOrigin);
        if (
          checked.valid &&
          (checked.normalized.startsWith('http://') || checked.normalized.startsWith('https://'))
        ) {
          return new URL(checked.normalized).origin;
        }
      }
    } catch {
      return null;
    }
  }

  return null;
}

export function resolveOpenHandsContext(
  search: string = typeof window !== 'undefined' ? window.location.search : '',
  win: Window | undefined = typeof window !== 'undefined' ? window : undefined,
  doc: Document | undefined = typeof document !== 'undefined' ? document : undefined,
): OpenHandsHostState {
  const params = new URLSearchParams(search);
  const bridge = win?.__OPENHANDS_CANVAS__ || win?.openhands;

  let isIframe = false;
  try {
    isIframe = Boolean(win && win.self !== win.top);
  } catch {
    isIframe = true;
  }
  const embedded = isIframe || Boolean(bridge) || params.get('embedded') === 'true';

  const conversationId =
    params.get('conversation_id') ||
    params.get('conversationId') ||
    bridge?.conversationId ||
    bridge?.conversation_id ||
    undefined;

  // Resolve and validate grimselUrl BEFORE deriving dbox/analyzer endpoints.
  const rawGrimselUrl =
    params.get('grimsel_url') ||
    params.get('grimselUrl') ||
    bridge?.settings?.grimselUrl ||
    bridge?.grimselUrl ||
    '';

  const validatedGrimselUrl = sanitizeOptionalUrl(rawGrimselUrl);
  // In embedded mode without explicit grimselUrl, default consistently to http://127.0.0.1:8000 before deriving API bases.
  const effectiveGrimselUrl = validatedGrimselUrl || (embedded ? DEFAULT_EMBEDDED_GRIMSEL_URL : '');

  const explicitDbox = sanitizeOptionalUrl(params.get('dbox_url'));
  const explicitAnalyzer = sanitizeOptionalUrl(params.get('analyzer_url') || bridge?.settings?.analyzerUrl);

  const dboxBaseUrl = explicitDbox || normalizeGatewayBase(effectiveGrimselUrl, 'dbox');
  const analyzerBaseUrl = explicitAnalyzer || normalizeGatewayBase(effectiveGrimselUrl, 'analyzer');

  // Security: NEVER read admin_key or admin_token from URL query parameters; only accept via trusted in-memory host bridge.
  const adminKey =
    bridge?.settings?.adminKey ||
    bridge?.adminKey ||
    bridge?.settings?.adminToken ||
    bridge?.adminToken ||
    undefined;
  const analyzerApiToken = bridge?.settings?.analyzerApiToken || bridge?.analyzerApiToken || undefined;

  const panelParam = params.get('panel');
  const initialPanel: 'panel1' | 'panel2' = panelParam === 'panel2' ? 'panel2' : 'panel1';

  const mockParam = params.get('mock');
  const defaultMock =
    mockParam === 'true' || mockParam === '1'
      ? true
      : mockParam === 'false' || mockParam === '0'
        ? false
        : bridge?.settings?.useMock;

  const trustedHostOrigin = resolveTrustedHostOrigin(win, doc);

  return {
    embedded,
    conversationId,
    grimselUrl: effectiveGrimselUrl || DEFAULT_EMBEDDED_GRIMSEL_URL,
    dboxBaseUrl,
    analyzerBaseUrl,
    adminKey,
    adminToken: adminKey,
    analyzerApiToken,
    initialPanel,
    defaultMock,
    trustedHostOrigin,
  };
}

export function subscribeOpenHandsHost(
  onUpdate: (patch: Partial<OpenHandsHostState>) => void,
  options?: {
    trustedHostOrigin?: string | null;
    currentGrimselUrl?: string;
  },
): () => void {
  if (typeof window === 'undefined') return () => {};

  const allowedOrigin =
    options?.trustedHostOrigin !== undefined
      ? options.trustedHostOrigin
      : resolveTrustedHostOrigin(window, document);

  let lastGrimselUrl = options?.currentGrimselUrl || DEFAULT_EMBEDDED_GRIMSEL_URL;

  const applyBridgeUpdate = (payload: Record<string, unknown>) => {
    const patch: Partial<OpenHandsHostState> = {};

    if (typeof payload.conversation_id === 'string') {
      patch.conversationId = payload.conversation_id;
    } else if (typeof payload.conversationId === 'string') {
      patch.conversationId = payload.conversationId;
    }

    const rawUrl =
      typeof payload.grimselUrl === 'string'
        ? payload.grimselUrl
        : typeof payload.grimsel_url === 'string'
          ? payload.grimsel_url
          : null;

    let originChanged = false;
    if (rawUrl) {
      const checked = validateHttpUrl(rawUrl);
      if (checked.valid) {
        originChanged = !isSameEffectiveOrigin(lastGrimselUrl, checked.normalized);
        lastGrimselUrl = checked.normalized;
        patch.grimselUrl = checked.normalized;
        patch.dboxBaseUrl = normalizeGatewayBase(checked.normalized, 'dbox');
        patch.analyzerBaseUrl = normalizeGatewayBase(checked.normalized, 'analyzer');
      }
    }

    if (typeof payload.adminKey === 'string') {
      patch.adminKey = payload.adminKey;
      patch.adminToken = payload.adminKey;
    } else if (typeof payload.adminToken === 'string') {
      patch.adminKey = payload.adminToken;
      patch.adminToken = payload.adminToken;
    } else if (originChanged) {
      patch.adminKey = '';
      patch.adminToken = '';
    }

    if (typeof payload.analyzerApiToken === 'string') {
      patch.analyzerApiToken = payload.analyzerApiToken;
    } else if (originChanged) {
      patch.analyzerApiToken = '';
    }

    if (typeof payload.useMock === 'boolean') {
      patch.defaultMock = payload.useMock;
    } else if (typeof payload.use_mock === 'boolean') {
      patch.defaultMock = payload.use_mock;
    }

    if (Object.keys(patch).length > 0) {
      onUpdate(patch);
    }
  };

  const bridge = window.__OPENHANDS_CANVAS__ || window.openhands;
  const unsubBridge = bridge?.onContextChange?.((ctx) => {
    applyBridgeUpdate(ctx as Record<string, unknown>);
  });

  const onMessage = (event: MessageEvent) => {
    // Strictly require message from window.parent AND matching the locked trustedHostOrigin.
    if (!allowedOrigin || event.origin !== allowedOrigin || event.source !== window.parent) {
      return;
    }
    const data = event.data as Record<string, unknown> | null;
    if (!data || typeof data !== 'object') return;
    const type = String(data.type || '');
    if (
      type !== 'openhands:context' &&
      type !== 'openhands:conversation_changed' &&
      type !== 'openhands:settings'
    ) {
      return;
    }
    const payload = (data.payload as Record<string, unknown>) || data;
    applyBridgeUpdate(payload);
  };

  window.addEventListener('message', onMessage);

  // Only post ready handshake when embedded in a parent window with a locked trusted origin (never '*').
  try {
    if (window.parent && window.parent !== window && allowedOrigin) {
      window.parent.postMessage(
        { type: 'grimsel:ready', appId: 'grimsel-console' },
        allowedOrigin,
      );
    }
  } catch {
    // ignore cross-origin postMessage restrictions
  }

  return () => {
    unsubBridge?.();
    window.removeEventListener('message', onMessage);
  };
}

export function toGrimselHostContext(state: OpenHandsHostState): HostContext {
  const adminKey = state.adminKey ?? state.adminToken;
  return {
    embedded: state.embedded,
    conversationId: state.conversationId,
    dboxBaseUrl: state.dboxBaseUrl,
    analyzerBaseUrl: state.analyzerBaseUrl,
    adminToken: adminKey,
    analyzerApiToken: state.analyzerApiToken,
    initialPanel: state.initialPanel,
    defaultMock: state.defaultMock,
    hostName: 'OpenHands Agent Canvas',
  };
}
