import type { ConnectionConfig, HostContext } from '@grimsel-web/types/api';
import { validateHttpUrl } from '@grimsel-web/lib/urlValidation';

export const CONFIG_STORAGE_KEY = 'config.json';
export const DEFAULT_LOCAL_GRIMSEL_URL = 'http://127.0.0.1:8000';
export const DEFAULT_GATEWAY_DBOX_BASE = '/api/dbox';
export const DEFAULT_GATEWAY_ANALYZER_BASE = '/api/analyzer';

export type CanvasDisposer = () => void;

export interface CanvasExtensionStorage {
  get: (key: string) => unknown | Promise<unknown>;
  set: (key: string, value: string) => void | Promise<void>;
  delete?: (key: string) => void | Promise<void>;
}

export interface CanvasPageMountContext {
  container: HTMLElement;
  path?: string;
  navigate?: (path: string) => void;
}

export interface CanvasConversationPanelMountContext {
  container: HTMLElement;
  conversationId?: string;
  navigate?: (path: string) => void;
}

export interface CanvasConversationPanelRegistration {
  id: string;
  title: string;
  mount: (ctx: CanvasConversationPanelMountContext) => CanvasDisposer | void;
}

export interface CanvasExtensionHost {
  apiVersion: string;
  extension: {
    name: string;
    version: string;
    resolvedRef?: string;
  };
  backend?: {
    id?: string;
    kind?: string;
    orgId?: string | null;
  };
  storage?: CanvasExtensionStorage;
  registerPage: (
    pageId: string,
    mount: (ctx: CanvasPageMountContext) => CanvasDisposer | void,
  ) => CanvasDisposer | void;
  registerConversationPanel?: (
    panel: CanvasConversationPanelRegistration,
  ) => CanvasDisposer | void;
}

export interface CanvasStoredConfig {
  grimselUrl?: string;
  dboxBaseUrl?: string;
  analyzerBaseUrl?: string;
  useMock?: boolean;
}

export interface ResolvedExtensionConfig {
  grimselUrl: string;
  dboxBaseUrl: string;
  analyzerBaseUrl: string;
  adminToken?: string;
  analyzerApiToken?: string;
  useMock: boolean;
  initialPanel: 'panel1' | 'panel2';
  source: 'storage' | 'bridge' | 'gateway-fallback' | 'local-fallback';
}

function sanitizeOptionalUrl(raw: unknown): string | undefined {
  if (typeof raw !== 'string') return undefined;
  const trimmed = raw.trim();
  if (!trimmed) return undefined;
  const checked = validateHttpUrl(trimmed);
  return checked.valid ? checked.normalized : undefined;
}

function deriveGatewayApiBase(grimselUrl: string, suffix: 'dbox' | 'analyzer'): string {
  if (!grimselUrl || grimselUrl === '/') {
    return `/api/${suffix}`;
  }
  const checked = validateHttpUrl(grimselUrl);
  if (!checked.valid) {
    return `/api/${suffix}`;
  }
  const clean = checked.normalized === '/' ? '' : checked.normalized;
  return `${clean}/api/${suffix}`;
}

export function parseStoredConfigRaw(raw: unknown): CanvasStoredConfig {
  if (raw === null || raw === undefined || raw === '') {
    return {};
  }
  let parsed: unknown = raw;
  if (typeof raw === 'string') {
    try {
      parsed = JSON.parse(raw);
    } catch {
      return {};
    }
  }
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    return {};
  }
  const obj = parsed as Record<string, unknown>;
  const grimselUrl = sanitizeOptionalUrl(obj.grimselUrl ?? obj.grimsel_url);
  const dboxBaseUrl = sanitizeOptionalUrl(
    obj.dboxBaseUrl ?? obj.dbox_base_url ?? obj.dboxUrl ?? obj.dbox_url,
  );
  const analyzerBaseUrl = sanitizeOptionalUrl(
    obj.analyzerBaseUrl ?? obj.analyzer_base_url ?? obj.analyzerUrl ?? obj.analyzer_url,
  );
  const rawMock = obj.useMock ?? obj.use_mock;
  const useMock = typeof rawMock === 'boolean' ? rawMock : undefined;

  return {
    ...(grimselUrl !== undefined ? { grimselUrl } : {}),
    ...(dboxBaseUrl !== undefined ? { dboxBaseUrl } : {}),
    ...(analyzerBaseUrl !== undefined ? { analyzerBaseUrl } : {}),
    ...(useMock !== undefined ? { useMock } : {}),
  };
}

export async function loadExtensionConfig(
  storage?: CanvasExtensionStorage,
): Promise<CanvasStoredConfig> {
  if (!storage?.get) {
    return {};
  }
  try {
    const raw = await storage.get(CONFIG_STORAGE_KEY);
    return parseStoredConfigRaw(raw);
  } catch {
    return {};
  }
}

export async function saveExtensionConfig(
  storage: CanvasExtensionStorage | undefined,
  input: CanvasStoredConfig,
): Promise<{ ok: true; config: CanvasStoredConfig } | { ok: false; error: string }> {
  const clean: CanvasStoredConfig = {};

  if (input.grimselUrl !== undefined && input.grimselUrl.trim() !== '') {
    const checked = validateHttpUrl(input.grimselUrl);
    if (!checked.valid) {
      return { ok: false, error: checked.error || 'Grimsel URL 无效 / Invalid Grimsel URL' };
    }
    clean.grimselUrl = checked.normalized;
  }

  if (input.dboxBaseUrl !== undefined && input.dboxBaseUrl.trim() !== '') {
    const checked = validateHttpUrl(input.dboxBaseUrl);
    if (!checked.valid) {
      return { ok: false, error: checked.error || 'dbox API URL 无效 / Invalid dbox URL' };
    }
    clean.dboxBaseUrl = checked.normalized;
  }

  if (input.analyzerBaseUrl !== undefined && input.analyzerBaseUrl.trim() !== '') {
    const checked = validateHttpUrl(input.analyzerBaseUrl);
    if (!checked.valid) {
      return { ok: false, error: checked.error || 'analyzer API URL 无效 / Invalid analyzer URL' };
    }
    clean.analyzerBaseUrl = checked.normalized;
  }

  if (typeof input.useMock === 'boolean') {
    clean.useMock = input.useMock;
  }

  if (storage?.set) {
    try {
      await storage.set(CONFIG_STORAGE_KEY, JSON.stringify(clean, null, 2));
    } catch (err) {
      return {
        ok: false,
        error: err instanceof Error ? err.message : 'Failed to persist extension config',
      };
    }
  }

  return { ok: true, config: clean };
}

function parseQueryFromPath(path?: string): URLSearchParams {
  if (!path) return new URLSearchParams();
  const qIdx = path.indexOf('?');
  if (qIdx === -1) return new URLSearchParams();
  return new URLSearchParams(path.slice(qIdx + 1));
}

export function resolveExtensionConfig(
  stored: CanvasStoredConfig,
  options?: {
    host?: CanvasExtensionHost;
    path?: string;
    win?: Window;
  },
): ResolvedExtensionConfig {
  const win = options?.win ?? (typeof window !== 'undefined' ? window : undefined);
  const bridge = win?.__OPENHANDS_CANVAS__ || win?.openhands;
  const pathParams = parseQueryFromPath(options?.path);

  const panelParam = pathParams.get('panel');
  const initialPanel: 'panel1' | 'panel2' = panelParam === 'panel2' ? 'panel2' : 'panel1';

  // Security: NEVER read admin_token or analyzer_token from URL query parameters.
  const adminToken = bridge?.settings?.adminToken || bridge?.adminToken || undefined;
  const analyzerApiToken =
    bridge?.settings?.analyzerApiToken || bridge?.analyzerApiToken || undefined;

  const useMock =
    stored.useMock !== undefined
      ? stored.useMock
      : bridge?.settings?.useMock !== undefined
        ? bridge.settings.useMock
        : false;

  if (stored.dboxBaseUrl || stored.grimselUrl) {
    const grimselUrl =
      stored.grimselUrl || (stored.dboxBaseUrl?.startsWith('/') ? '/' : DEFAULT_LOCAL_GRIMSEL_URL);
    const dboxBaseUrl = stored.dboxBaseUrl || deriveGatewayApiBase(grimselUrl, 'dbox');
    const analyzerBaseUrl =
      stored.analyzerBaseUrl ||
      (stored.dboxBaseUrl === DEFAULT_GATEWAY_DBOX_BASE
        ? DEFAULT_GATEWAY_ANALYZER_BASE
        : deriveGatewayApiBase(grimselUrl, 'analyzer'));
    return {
      grimselUrl,
      dboxBaseUrl,
      analyzerBaseUrl,
      adminToken,
      analyzerApiToken,
      useMock,
      initialPanel,
      source: 'storage',
    };
  }

  const bridgeGrimselUrl = sanitizeOptionalUrl(bridge?.settings?.grimselUrl || bridge?.grimselUrl);
  if (bridgeGrimselUrl) {
    const bridgeAnalyzer = sanitizeOptionalUrl(bridge?.settings?.analyzerUrl);
    return {
      grimselUrl: bridgeGrimselUrl,
      dboxBaseUrl: deriveGatewayApiBase(bridgeGrimselUrl, 'dbox'),
      analyzerBaseUrl: bridgeAnalyzer || deriveGatewayApiBase(bridgeGrimselUrl, 'analyzer'),
      adminToken,
      analyzerApiToken,
      useMock,
      initialPanel,
      source: 'bridge',
    };
  }

  const preferGatewayProxy =
    options?.host?.backend?.kind === 'gateway' ||
    options?.host?.backend?.kind === 'cloud' ||
    win?.location?.protocol === 'https:';

  if (preferGatewayProxy) {
    return {
      grimselUrl: '/',
      dboxBaseUrl: DEFAULT_GATEWAY_DBOX_BASE,
      analyzerBaseUrl: DEFAULT_GATEWAY_ANALYZER_BASE,
      adminToken,
      analyzerApiToken,
      useMock,
      initialPanel,
      source: 'gateway-fallback',
    };
  }

  return {
    grimselUrl: DEFAULT_LOCAL_GRIMSEL_URL,
    dboxBaseUrl: deriveGatewayApiBase(DEFAULT_LOCAL_GRIMSEL_URL, 'dbox'),
    analyzerBaseUrl: deriveGatewayApiBase(DEFAULT_LOCAL_GRIMSEL_URL, 'analyzer'),
    adminToken,
    analyzerApiToken,
    useMock,
    initialPanel,
    source: 'local-fallback',
  };
}

export function toExtensionHostContext(
  resolved: ResolvedExtensionConfig,
  conversationId?: string,
): HostContext {
  return {
    embedded: true,
    conversationId,
    dboxBaseUrl: resolved.dboxBaseUrl,
    analyzerBaseUrl: resolved.analyzerBaseUrl,
    adminToken: resolved.adminToken,
    analyzerApiToken: resolved.analyzerApiToken,
    initialPanel: resolved.initialPanel,
    defaultMock: resolved.useMock,
    hostName: 'OpenHands Canvas Extension',
  };
}

export function toExtensionConnectionConfig(resolved: ResolvedExtensionConfig): ConnectionConfig {
  return {
    dboxBaseUrl: resolved.dboxBaseUrl,
    analyzerBaseUrl: resolved.analyzerBaseUrl,
    adminToken: resolved.adminToken || '',
    analyzerApiToken: resolved.analyzerApiToken || '',
    useMock: resolved.useMock,
    analyzerFallbackMock: false,
  };
}

export function sanitizeConversationKey(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed) return '';
  let sanitized = trimmed.replace(/[^A-Za-z0-9._-]/g, '_');
  while (sanitized.includes('..')) {
    sanitized = sanitized.replace(/\.\./g, '_');
  }
  sanitized = sanitized.replace(/^\.+/, '').slice(0, 128);
  return sanitized;
}

/**
 * Strictly matches an agent's conversation_id against the active OpenHands conversationId.
 * Never performs permissive substring matching and never matches when conversationId is empty.
 */
export function matchesConversationId(
  agentConversationId: string | null | undefined,
  conversationId: string | undefined,
): boolean {
  const target = (conversationId || '').trim();
  const candidate = (agentConversationId || '').trim();
  if (!target || !candidate) return false;
  if (candidate === target) return true;
  const sanitizedTarget = sanitizeConversationKey(target);
  return Boolean(sanitizedTarget && candidate === sanitizedTarget);
}
