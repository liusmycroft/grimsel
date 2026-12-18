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

export type ReadStoredConfigResult =
  | {
      status: 'missing';
      config: CanvasStoredConfig;
      rawObject: Record<string, unknown>;
    }
  | {
      status: 'ok';
      config: CanvasStoredConfig;
      rawObject: Record<string, unknown>;
    }
  | {
      status: 'parse_error';
      error: string;
    }
  | {
      status: 'read_error';
      error: string;
    };

export type SaveExtensionConfigResult =
  | { ok: true; config: CanvasStoredConfig }
  | { ok: false; error: string; retryable: boolean };

export interface ResolvedExtensionConfig {
  grimselUrl: string;
  dboxBaseUrl: string;
  analyzerBaseUrl: string;
  adminKey?: string;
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

function isMissingStorageError(err: unknown): boolean {
  if (!err || typeof err !== 'object') {
    if (typeof err === 'string') {
      return /\bENOENT\b|no such file|not found/i.test(err);
    }
    return false;
  }
  const rec = err as { code?: unknown; name?: unknown; message?: unknown };
  if (
    rec.code === 'ENOENT' ||
    rec.code === 'ERR_NOT_FOUND' ||
    rec.name === 'NotFoundError'
  ) {
    return true;
  }
  if (typeof rec.message === 'string' && /\bENOENT\b|no such file/i.test(rec.message)) {
    return true;
  }
  return false;
}

function extractStoredConfigFromObject(obj: Record<string, unknown>): CanvasStoredConfig {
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

/**
 * Strictly parses raw stored config, distinguishing an absent/empty entry from
 * malformed JSON or non-object payloads so callers never overwrite corrupted state.
 */
export function parseStoredConfigRawStrict(raw: unknown): ReadStoredConfigResult {
  if (raw === null || raw === undefined || (typeof raw === 'string' && raw.trim() === '')) {
    return { status: 'missing', config: {}, rawObject: {} };
  }
  let parsed: unknown = raw;
  if (typeof raw === 'string') {
    try {
      parsed = JSON.parse(raw);
    } catch (err) {
      return {
        status: 'parse_error',
        error: err instanceof Error ? err.message : 'Malformed JSON in config.json',
      };
    }
  }
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    return {
      status: 'parse_error',
      error: 'Stored config.json must be a JSON object',
    };
  }
  const rawObject = { ...(parsed as Record<string, unknown>) };
  return {
    status: 'ok',
    config: extractStoredConfigFromObject(rawObject),
    rawObject,
  };
}

export function parseStoredConfigRaw(raw: unknown): CanvasStoredConfig {
  const strict = parseStoredConfigRawStrict(raw);
  return strict.status === 'ok' || strict.status === 'missing' ? strict.config : {};
}

export async function readExtensionConfig(
  storage?: CanvasExtensionStorage,
): Promise<ReadStoredConfigResult> {
  if (!storage?.get) {
    return { status: 'missing', config: {}, rawObject: {} };
  }
  try {
    const raw = await storage.get(CONFIG_STORAGE_KEY);
    return parseStoredConfigRawStrict(raw);
  } catch (err) {
    if (isMissingStorageError(err)) {
      return { status: 'missing', config: {}, rawObject: {} };
    }
    return {
      status: 'read_error',
      error: err instanceof Error ? err.message : String(err),
    };
  }
}

export async function loadExtensionConfig(
  storage?: CanvasExtensionStorage,
): Promise<CanvasStoredConfig> {
  const res = await readExtensionConfig(storage);
  return res.status === 'ok' || res.status === 'missing' ? res.config : {};
}

export async function saveExtensionConfig(
  storage: CanvasExtensionStorage | undefined,
  input: CanvasStoredConfig,
  existingFallback?: CanvasStoredConfig,
): Promise<SaveExtensionConfigResult> {
  let existing: CanvasStoredConfig;
  let existingRawObject: Record<string, unknown> = {};

  if (storage?.get) {
    const readResult = await readExtensionConfig(storage);
    if (readResult.status === 'read_error') {
      return {
        ok: false,
        error: `读取现有配置失败（${readResult.error}），为防止覆盖其他已保存字段已中止保存，请重试。`,
        retryable: true,
      };
    }
    if (readResult.status === 'parse_error') {
      return {
        ok: false,
        error: `现有 config.json 格式损坏（${readResult.error}），为防止覆盖其他已保存字段已中止保存，请修复后重试。`,
        retryable: true,
      };
    }
    existing = readResult.config;
    existingRawObject = { ...readResult.rawObject };
  } else {
    existing = existingFallback ?? {};
  }

  const clean: CanvasStoredConfig = { ...existing };
  const persisted: Record<string, unknown> = { ...existingRawObject };

  if (input.grimselUrl !== undefined) {
    delete persisted.grimsel_url;
    if (input.grimselUrl.trim() === '') {
      delete clean.grimselUrl;
      delete persisted.grimselUrl;
    } else {
      const checked = validateHttpUrl(input.grimselUrl);
      if (!checked.valid) {
        return {
          ok: false,
          error: checked.error || 'Grimsel URL 无效 / Invalid Grimsel URL',
          retryable: false,
        };
      }
      clean.grimselUrl = checked.normalized;
      persisted.grimselUrl = checked.normalized;
    }
  } else if (clean.grimselUrl !== undefined) {
    persisted.grimselUrl = clean.grimselUrl;
  }

  if (input.dboxBaseUrl !== undefined) {
    delete persisted.dbox_base_url;
    delete persisted.dboxUrl;
    delete persisted.dbox_url;
    if (input.dboxBaseUrl.trim() === '') {
      delete clean.dboxBaseUrl;
      delete persisted.dboxBaseUrl;
    } else {
      const checked = validateHttpUrl(input.dboxBaseUrl);
      if (!checked.valid) {
        return {
          ok: false,
          error: checked.error || 'dbox API URL 无效 / Invalid dbox URL',
          retryable: false,
        };
      }
      clean.dboxBaseUrl = checked.normalized;
      persisted.dboxBaseUrl = checked.normalized;
    }
  } else if (clean.dboxBaseUrl !== undefined) {
    persisted.dboxBaseUrl = clean.dboxBaseUrl;
  }

  if (input.analyzerBaseUrl !== undefined) {
    delete persisted.analyzer_base_url;
    delete persisted.analyzerUrl;
    delete persisted.analyzer_url;
    if (input.analyzerBaseUrl.trim() === '') {
      delete clean.analyzerBaseUrl;
      delete persisted.analyzerBaseUrl;
    } else {
      const checked = validateHttpUrl(input.analyzerBaseUrl);
      if (!checked.valid) {
        return {
          ok: false,
          error: checked.error || 'analyzer API URL 无效 / Invalid analyzer URL',
          retryable: false,
        };
      }
      clean.analyzerBaseUrl = checked.normalized;
      persisted.analyzerBaseUrl = checked.normalized;
    }
  } else if (clean.analyzerBaseUrl !== undefined) {
    persisted.analyzerBaseUrl = clean.analyzerBaseUrl;
  }

  if (typeof input.useMock === 'boolean') {
    delete persisted.use_mock;
    clean.useMock = input.useMock;
    persisted.useMock = input.useMock;
  } else if (clean.useMock !== undefined) {
    persisted.useMock = clean.useMock;
  }

  if (storage?.set) {
    try {
      await storage.set(CONFIG_STORAGE_KEY, JSON.stringify(persisted, null, 2));
    } catch (err) {
      return {
        ok: false,
        error: err instanceof Error ? err.message : 'Failed to persist extension config',
        retryable: true,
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

  // Security: NEVER read admin_key, admin_token, or analyzer_token from URL query parameters.
  const adminKey =
    bridge?.settings?.adminKey ||
    bridge?.adminKey ||
    bridge?.settings?.adminToken ||
    bridge?.adminToken ||
    undefined;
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
      adminKey,
      adminToken: adminKey,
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
      adminKey,
      adminToken: adminKey,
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
      adminKey,
      adminToken: adminKey,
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
    adminKey,
    adminToken: adminKey,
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
