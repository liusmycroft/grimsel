import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertOctagon,
  Bell,
  Cpu,
  Database,
  Settings2,
  Shield,
  ShieldCheck,
} from 'lucide-react';
import { GrimselApiClient } from '../lib/apiClient';
import { hashText, shortHash } from '../lib/format';
import { isSameEffectiveOrigin, validateHttpUrl } from '../lib/urlValidation';
import type {
  ConnectionConfig,
  DboxHealthResponse,
  DefectFinding,
  GetPoliciesResponse,
  HostContext,
  AnalyzerHealthResponse,
  SourceSpan,
} from '../types/api';
import type { JumpSpanTarget } from './common/CodeEditor';
import { Drawer } from './common/Drawer';
import { ErrorBoundary } from './common/ErrorBoundary';
import { Panel1Runtime, type Panel1Tab } from './panel1/Panel1Runtime';
import type { BoundStaticAnalysis } from './panel1/PolicyWorkbench';
import { Panel2Analyzer, type Panel2Tab } from './panel2/Panel2Analyzer';

const STORAGE_KEY = 'grimsel:connection-config:v1';
const SESSION_TOKEN_KEY = 'grimsel:session-tokens:v1';

interface NonSecretStoredConfig {
  dboxBaseUrl?: string;
  analyzerBaseUrl?: string;
  useMock?: boolean;
  analyzerFallbackMock?: boolean;
}

interface SessionTokenBundle {
  adminToken?: string;
  analyzerApiToken?: string;
}

function readSessionTokens(): SessionTokenBundle {
  try {
    const raw = window.sessionStorage?.getItem(SESSION_TOKEN_KEY);
    if (raw) return JSON.parse(raw) as SessionTokenBundle;
  } catch {
    // ignore storage errors
  }
  return {};
}

function writeSessionTokens(adminToken: string, analyzerApiToken: string): void {
  try {
    if (!adminToken && !analyzerApiToken) {
      window.sessionStorage?.removeItem(SESSION_TOKEN_KEY);
    } else {
      window.sessionStorage?.setItem(
        SESSION_TOKEN_KEY,
        JSON.stringify({ adminToken, analyzerApiToken }),
      );
    }
  } catch {
    // ignore storage errors
  }
}

function getInitialConfig(hostContext?: HostContext): ConnectionConfig {
  const envMock =
    typeof import.meta !== 'undefined' &&
    (import.meta as { env?: Record<string, string> }).env?.VITE_USE_MOCK === 'true';

  let saved: NonSecretStoredConfig = {};
  try {
    const raw = window.localStorage?.getItem(STORAGE_KEY);
    if (raw) {
      const parsed = JSON.parse(raw) as Record<string, unknown>;
      // Scrub legacy adminToken if it ever existed in localStorage.
      if ('adminToken' in parsed || 'analyzerApiToken' in parsed) {
        const clean: NonSecretStoredConfig = {
          dboxBaseUrl: typeof parsed.dboxBaseUrl === 'string' ? parsed.dboxBaseUrl : undefined,
          analyzerBaseUrl: typeof parsed.analyzerBaseUrl === 'string' ? parsed.analyzerBaseUrl : undefined,
          useMock: typeof parsed.useMock === 'boolean' ? parsed.useMock : undefined,
          analyzerFallbackMock:
            typeof parsed.analyzerFallbackMock === 'boolean' ? parsed.analyzerFallbackMock : undefined,
        };
        window.localStorage?.setItem(STORAGE_KEY, JSON.stringify(clean));
        saved = clean;
      } else {
        saved = parsed as NonSecretStoredConfig;
      }
    }
  } catch {
    // ignore storage errors
  }

  const sessionTokens = readSessionTokens();

  const rawDbox = hostContext?.dboxBaseUrl || saved.dboxBaseUrl || '/api/dbox';
  const rawAnalyzer = hostContext?.analyzerBaseUrl || saved.analyzerBaseUrl || '/api/analyzer';
  const dboxValid = validateHttpUrl(rawDbox);
  const analyzerValid = validateHttpUrl(rawAnalyzer);

  return {
    dboxBaseUrl: dboxValid.valid ? dboxValid.normalized : '/api/dbox',
    analyzerBaseUrl: analyzerValid.valid ? analyzerValid.normalized : '/api/analyzer',
    adminToken: hostContext?.adminToken ?? sessionTokens.adminToken ?? '',
    analyzerApiToken: hostContext?.analyzerApiToken ?? sessionTokens.analyzerApiToken ?? '',
    useMock:
      hostContext?.defaultMock !== undefined
        ? hostContext.defaultMock
        : saved.useMock !== undefined
          ? saved.useMock
          : envMock,
    analyzerFallbackMock: saved.analyzerFallbackMock ?? false,
  };
}

export function GrimselConsole({
  hostContext,
  clientOverride,
}: {
  hostContext?: HostContext;
  clientOverride?: GrimselApiClient;
}) {
  const [config, setConfig] = useState<ConnectionConfig>(() => getInitialConfig(hostContext));
  const [draftConfig, setDraftConfig] = useState<ConnectionConfig>(config);
  const [configFormError, setConfigFormError] = useState<string | null>(null);
  const [settingsOpen, setSettingsOpen] = useState(false);

  const client = useMemo(() => {
    if (clientOverride) {
      clientOverride.updateConfig(config);
      return clientOverride;
    }
    return new GrimselApiClient(config);
  }, [clientOverride, config]);

  // Sync dynamic hostContext updates (e.g. trusted postMessage from OpenHands host).
  // Clears stale tokens immediately whenever an endpoint origin changes.
  useEffect(() => {
    if (!hostContext) return;
    setConfig((prev) => {
      const nextDboxChecked = hostContext.dboxBaseUrl
        ? validateHttpUrl(hostContext.dboxBaseUrl)
        : null;
      const nextAnalyzerChecked = hostContext.analyzerBaseUrl
        ? validateHttpUrl(hostContext.analyzerBaseUrl)
        : null;

      const nextDbox = nextDboxChecked?.valid ? nextDboxChecked.normalized : prev.dboxBaseUrl;
      const nextAnalyzer = nextAnalyzerChecked?.valid ? nextAnalyzerChecked.normalized : prev.analyzerBaseUrl;

      const dboxOriginChanged = !isSameEffectiveOrigin(prev.dboxBaseUrl, nextDbox);
      const analyzerOriginChanged = !isSameEffectiveOrigin(prev.analyzerBaseUrl, nextAnalyzer);

      const nextAdminToken =
        hostContext.adminToken !== undefined
          ? hostContext.adminToken
          : dboxOriginChanged
            ? ''
            : prev.adminToken;
      const nextAnalyzerToken =
        hostContext.analyzerApiToken !== undefined
          ? hostContext.analyzerApiToken
          : analyzerOriginChanged
            ? ''
            : prev.analyzerApiToken;
      const nextUseMock =
        hostContext.defaultMock !== undefined ? hostContext.defaultMock : prev.useMock;

      if (
        nextDbox === prev.dboxBaseUrl &&
        nextAnalyzer === prev.analyzerBaseUrl &&
        nextAdminToken === prev.adminToken &&
        nextAnalyzerToken === prev.analyzerApiToken &&
        nextUseMock === prev.useMock
      ) {
        return prev;
      }

      writeSessionTokens(nextAdminToken, nextAnalyzerToken);
      return {
        ...prev,
        dboxBaseUrl: nextDbox,
        analyzerBaseUrl: nextAnalyzer,
        adminToken: nextAdminToken,
        analyzerApiToken: nextAnalyzerToken,
        useMock: nextUseMock,
      };
    });
  }, [
    hostContext?.dboxBaseUrl,
    hostContext?.analyzerBaseUrl,
    hostContext?.adminToken,
    hostContext?.analyzerApiToken,
    hostContext?.defaultMock,
  ]);

  // Top-level navigation state (supports URL deep links ?panel=panel1|panel2&tab=...)
  const initialDeepLink = useMemo(() => {
    const validPanel1Tabs = new Set<Panel1Tab>(['agents', 'policy', 'governance', 'audit']);
    const validPanel2Tabs = new Set<Panel2Tab>(['exposure', 'perimeter', 'gate']);
    let panel: 'panel1' | 'panel2' = hostContext?.initialPanel || 'panel1';
    let p1Tab: Panel1Tab = 'agents';
    let p2Tab: Panel2Tab = 'exposure';
    if (typeof window !== 'undefined' && window.location?.search) {
      const params = new URLSearchParams(window.location.search);
      const qPanel = params.get('panel');
      const qTab = params.get('tab');
      if (!hostContext?.initialPanel && (qPanel === 'panel1' || qPanel === 'panel2')) {
        panel = qPanel;
      }
      if (qTab && validPanel1Tabs.has(qTab as Panel1Tab)) {
        p1Tab = qTab as Panel1Tab;
      }
      if (qTab && validPanel2Tabs.has(qTab as Panel2Tab)) {
        p2Tab = qTab as Panel2Tab;
      }
    }
    return { panel, p1Tab, p2Tab };
  }, [hostContext?.initialPanel]);

  const [activePanel, setActivePanel] = useState<'panel1' | 'panel2'>(initialDeepLink.panel);
  const [panel1Tab, setPanel1Tab] = useState<Panel1Tab>(initialDeepLink.p1Tab);
  const [panel2Tab, setPanel2Tab] = useState<Panel2Tab>(initialDeepLink.p2Tab);
  const [policyTarget, setPolicyTarget] = useState<'live' | 'draft'>('draft');

  // Shared runtime/policy state
  const [dboxHealth, setDboxHealth] = useState<DboxHealthResponse | null>(null);
  const [dboxOnline, setDboxOnline] = useState(true);
  const [analyzerHealth, setAnalyzerHealth] = useState<AnalyzerHealthResponse | null>(null);
  const [analyzerUnavailable, setAnalyzerUnavailable] = useState(false);

  const [livePolicy, setLivePolicy] = useState<GetPoliciesResponse | null>(null);
  const [draftSource, setDraftSource] = useState('');
  const [boundAnalysis, setBoundAnalysis] = useState<BoundStaticAnalysis | null>(null);
  const [jumpTarget, setJumpTarget] = useState<JumpSpanTarget | null>(null);
  const [spanDriftWarning, setSpanDriftWarning] = useState<string | null>(null);
  const jumpSeqRef = useRef(0);

  // Unread deny counter & audit jump filter
  const [unreadDenies, setUnreadDenies] = useState(0);
  const [auditAgentFilter, setAuditAgentFilter] = useState<string | undefined>(undefined);
  const bgLastAuditIdRef = useRef<number>(0);
  const activeViewRef = useRef({ activePanel, panel1Tab });
  useEffect(() => {
    activeViewRef.current = { activePanel, panel1Tab };
  }, [activePanel, panel1Tab]);

  // Stable callback reference so 12s health polling re-renders never trigger AuditStreamView SSE reconnects.
  const handleNewDenyCount = useCallback((delta: number) => {
    const { activePanel: panel, panel1Tab: tab } = activeViewRef.current;
    if (panel !== 'panel1' || tab !== 'audit') {
      setUnreadDenies((n) => n + delta);
    }
  }, []);

  const persistConfig = (nextInput: ConnectionConfig): boolean => {
    const dboxCheck = validateHttpUrl(nextInput.dboxBaseUrl);
    if (!dboxCheck.valid) {
      setConfigFormError(`dbox-server 地址无效：${dboxCheck.error}`);
      return false;
    }
    const analyzerCheck = validateHttpUrl(nextInput.analyzerBaseUrl);
    if (!analyzerCheck.valid) {
      setConfigFormError(`analyzer-service 地址无效：${analyzerCheck.error}`);
      return false;
    }
    setConfigFormError(null);

    const dboxOriginChanged = !isSameEffectiveOrigin(config.dboxBaseUrl, dboxCheck.normalized);
    const analyzerOriginChanged = !isSameEffectiveOrigin(config.analyzerBaseUrl, analyzerCheck.normalized);

    // Prevent leaking previous origin's token to a new origin if user switched host without entering a new token.
    const adminToken =
      dboxOriginChanged && nextInput.adminToken === config.adminToken ? '' : nextInput.adminToken;
    const analyzerApiToken =
      analyzerOriginChanged && nextInput.analyzerApiToken === config.analyzerApiToken ? '' : nextInput.analyzerApiToken;

    const sanitized: ConnectionConfig = {
      dboxBaseUrl: dboxCheck.normalized,
      analyzerBaseUrl: analyzerCheck.normalized,
      adminToken,
      analyzerApiToken,
      useMock: nextInput.useMock,
      analyzerFallbackMock: nextInput.analyzerFallbackMock,
    };

    setConfig(sanitized);
    setDraftConfig(sanitized);
    writeSessionTokens(sanitized.adminToken, sanitized.analyzerApiToken);

    try {
      const nonSecret: NonSecretStoredConfig = {
        dboxBaseUrl: sanitized.dboxBaseUrl,
        analyzerBaseUrl: sanitized.analyzerBaseUrl,
        useMock: sanitized.useMock,
        analyzerFallbackMock: sanitized.analyzerFallbackMock,
      };
      window.localStorage?.setItem(STORAGE_KEY, JSON.stringify(nonSecret));
    } catch {
      // ignore storage errors
    }
    return true;
  };

  const refreshHealthAndPolicy = useCallback(
    async (syncDraftIfEmpty = false) => {
      try {
        const h = await client.getDboxHealth();
        setDboxHealth(h);
        setDboxOnline(true);
        if (!h.poisoned) {
          try {
            const pol = await client.getPolicies();
            setLivePolicy(pol);
            setDraftSource((prev) => (syncDraftIfEmpty || !prev ? pol.source : prev));
          } catch {
            // Keep health diagnostic visible even if policies fetch fails during storage_error
          }
        }
      } catch {
        setDboxOnline(false);
      }

      try {
        const oh = await client.getAnalyzerHealth();
        setAnalyzerHealth(oh);
        setAnalyzerUnavailable(false);
      } catch {
        setAnalyzerHealth(null);
        setAnalyzerUnavailable(true);
      }
    },
    [client],
  );

  useEffect(() => {
    void refreshHealthAndPolicy(true);
    const timer = setInterval(() => void refreshHealthAndPolicy(false), 12000);
    return () => clearInterval(timer);
  }, [refreshHealthAndPolicy]);

  // Background deny badge subscription when user is not looking at the audit stream
  const isAuditVisible = activePanel === 'panel1' && panel1Tab === 'audit';
  useEffect(() => {
    if (isAuditVisible) {
      return;
    }
    const ac = new AbortController();
    client.subscribeAuditStream(
      {
        decision: 'deny',
        getLastEventId: () =>
          bgLastAuditIdRef.current > 0 ? String(bgLastAuditIdRef.current) : undefined,
      },
      {
        onDecision: (rec) => {
          if (rec.audit_id > bgLastAuditIdRef.current) {
            bgLastAuditIdRef.current = rec.audit_id;
          }
          if (rec.decision === 'deny') {
            setUnreadDenies((n) => n + 1);
          }
        },
      },
      ac.signal,
    );
    return () => ac.abort();
  }, [client, isAuditVisible]);

  const handleJumpToSpan = (
    span: SourceSpan,
    findings?: DefectFinding[],
    analyzedSource?: string,
    sourceKind?: 'live' | 'draft',
  ) => {
    if (findings && analyzedSource !== undefined) {
      setBoundAnalysis((prev) => ({
        policyHash: hashText(analyzedSource),
        modelHash: livePolicy?.model_hash || dboxHealth?.model_hash,
        findings,
        comparison: prev && prev.policyHash === hashText(analyzedSource) ? prev.comparison : null,
      }));
    }

    if (sourceKind === 'live' && livePolicy && draftSource !== livePolicy.source) {
      setSpanDriftWarning(
        `定位提示：该缺陷来自“线上现役策略 (gen-${livePolicy.generation})”第 ${span.start_line} 行，但当前 Panel 1 编辑器草稿已修改，行号可能存在偏移。`,
      );
    } else {
      setSpanDriftWarning(null);
    }

    jumpSeqRef.current += 1;
    setActivePanel('panel1');
    setPanel1Tab('policy');
    setJumpTarget({ span, seq: jumpSeqRef.current });
  };

  const handleInspectAgentDenies = (agentId: string) => {
    setAuditAgentFilter(agentId);
    setActivePanel('panel1');
    setPanel1Tab('audit');
    setUnreadDenies(0);
  };

  const handleOpenAuditFromBadge = () => {
    setUnreadDenies(0);
    setActivePanel('panel1');
    setPanel1Tab('audit');
  };

  const toggleMockMode = () => {
    const next: ConnectionConfig = {
      ...config,
      useMock: !config.useMock,
      analyzerFallbackMock: false,
    };
    persistConfig(next);
    setDraftSource('');
    setBoundAnalysis(null);
  };

  const enableAnalyzerFallbackMock = () => {
    const next: ConnectionConfig = { ...config, analyzerFallbackMock: true };
    persistConfig(next);
    setAnalyzerUnavailable(false);
  };

  const analyzerPoolLabel = client.isAnalyzerMock()
    ? `cvc5 ${analyzerHealth?.active_jobs ?? 0}/${analyzerHealth?.max_concurrency ?? 4} (Mock)`
    : analyzerUnavailable
      ? 'Analyzer 离线'
      : `cvc5 ${analyzerHealth?.active_jobs ?? 0}/${analyzerHealth?.max_concurrency ?? 4}`;

  const isPoisoned = Boolean(dboxHealth?.poisoned);
  const isStorageError = Boolean(
    dboxHealth && !dboxHealth.poisoned && dboxHealth.status === 'storage_error',
  );
  const isDegraded = Boolean(dboxHealth && !isPoisoned && !isStorageError && dboxHealth.status !== 'ok');

  return (
    <ErrorBoundary>
      <div className="flex min-h-screen flex-col bg-slate-50 text-slate-900">
        {/* Top Control Plane Header */}
        <header className="sticky top-0 z-30 border-b border-slate-800 bg-slate-950 text-slate-100">
          <div
            className={`mx-auto flex flex-wrap items-center justify-between gap-3 ${
              hostContext?.embedded ? 'px-3 py-2' : 'max-w-[1480px] px-5 py-2.5'
            }`}
          >
            {/* Left: Brand & Dual-Core Panel Switch */}
            <div className="flex flex-wrap items-center gap-4">
              <div className="flex items-center gap-2">
                <div className="flex h-7 w-7 items-center justify-center rounded-md bg-blue-600 text-white">
                  <Shield className="h-4 w-4" />
                </div>
                <div className="leading-tight">
                  <div className="text-sm font-semibold tracking-tight text-white">
                    Grimsel
                  </div>
                  {!hostContext?.embedded && (
                    <div className="text-[10px] text-slate-400">
                      Agent Runtime Control Plane &amp; Formal Policy Analyzer
                    </div>
                  )}
                </div>
              </div>

              <div className="inline-flex rounded-md bg-slate-900 p-0.5 ring-1 ring-slate-800">
                <button
                  type="button"
                  onClick={() => setActivePanel('panel1')}
                  className={`rounded px-3 py-1.5 text-xs font-medium transition ${
                    activePanel === 'panel1'
                      ? 'bg-blue-600 text-white shadow-xs'
                      : 'text-slate-300 hover:text-white'
                  }`}
                >
                  Panel 1 · 运行时管控与风控台
                </button>
                <button
                  type="button"
                  onClick={() => setActivePanel('panel2')}
                  className={`rounded px-3 py-1.5 text-xs font-medium transition ${
                    activePanel === 'panel2'
                      ? 'bg-blue-600 text-white shadow-xs'
                      : 'text-slate-300 hover:text-white'
                  }`}
                >
                  Panel 2 · 策略静态分析台
                </button>
              </div>
            </div>

            {/* Right: Generation, Poisoned Alert, cvc5 Pool, Unread Deny Badge, Mock/Live Switch, Connection Drawer */}
            <div className="flex flex-wrap items-center gap-2 text-xs">
              {isPoisoned && (
                <div
                  data-testid="pdp-poisoned-badge"
                  className="inline-flex items-center gap-1 rounded border border-rose-500 bg-rose-600 px-2 py-1 font-mono text-[11px] font-bold text-white"
                >
                  <AlertOctagon className="h-3.5 w-3.5" />
                  POISONED
                </div>
              )}

              {isStorageError && (
                <div
                  data-testid="pdp-storage-error-badge"
                  className="inline-flex items-center gap-1 rounded border border-amber-400 bg-amber-600 px-2 py-1 font-mono text-[11px] font-bold text-white"
                >
                  <AlertOctagon className="h-3.5 w-3.5" />
                  STORAGE ERROR
                </div>
              )}

              {/* Active Policy Generation */}
              <div
                title={
                  isPoisoned
                    ? 'dbox-server Authorizer 已进入 Poisoned 状态（503 Fail-Closed）'
                    : isStorageError
                      ? 'dbox-server 持久化/审计存储故障（status=storage_error，HTTP 503 Fail-Closed）'
                      : isDegraded
                        ? `dbox-server 状态异常（status=${dboxHealth?.status}）`
                        : dboxOnline
                          ? 'dbox-server 在线'
                          : 'dbox-server 连接失败'
                }
                className="inline-flex items-center gap-1.5 rounded border border-slate-800 bg-slate-900 px-2.5 py-1 font-mono text-[11px]"
              >
                <span
                  data-testid="dbox-health-dot"
                  className={`h-2 w-2 rounded-full ${
                    isPoisoned || !dboxOnline
                      ? 'bg-rose-500 animate-pulse'
                      : isStorageError || isDegraded
                        ? 'bg-amber-400 animate-pulse'
                        : 'bg-emerald-400'
                  }`}
                />
                <span className="text-slate-400">gen</span>
                <span className="font-semibold text-white">
                  {dboxHealth?.generation ?? livePolicy?.generation ?? '-'}
                </span>
                {(dboxHealth?.model_hash || livePolicy?.model_hash) && (
                  <span
                    className="border-l border-slate-700 pl-1.5 text-[10px] text-slate-400"
                    title={`Security Model Bundle model_hash: ${dboxHealth?.model_hash || livePolicy?.model_hash}`}
                  >
                    {shortHash(dboxHealth?.model_hash || livePolicy?.model_hash)}
                  </span>
                )}
              </div>

              {/* Analyzer cvc5 Pool Watermark */}
              <button
                type="button"
                onClick={() => setActivePanel('panel2')}
                title="analyzer-service cvc5 求解池并发水位"
                className={`inline-flex items-center gap-1.5 rounded border px-2.5 py-1 font-mono text-[11px] ${
                  analyzerUnavailable && !client.isAnalyzerMock()
                    ? 'border-amber-500/50 bg-amber-950/60 text-amber-200'
                    : 'border-slate-800 bg-slate-900 text-slate-200'
                }`}
              >
                <Cpu className="h-3.5 w-3.5 text-slate-400" />
                <span>{analyzerPoolLabel}</span>
              </button>

              {/* Unread Deny Counter */}
              <button
                type="button"
                onClick={handleOpenAuditFromBadge}
                aria-label="查看未读 Deny 拦截"
                className={`relative inline-flex items-center gap-1.5 rounded border px-2.5 py-1 text-[11px] font-medium transition ${
                  unreadDenies > 0
                    ? 'border-rose-500/70 bg-rose-950/80 text-rose-100'
                    : 'border-slate-800 bg-slate-900 text-slate-300 hover:text-white'
                }`}
              >
                <Bell className="h-3.5 w-3.5" />
                <span>Deny</span>
                <span
                  data-testid="unread-deny-count"
                  className={`rounded-full px-1.5 py-0.2 font-mono text-[10px] font-bold ${
                    unreadDenies > 0 ? 'bg-rose-500 text-white' : 'bg-slate-800 text-slate-400'
                  }`}
                >
                  {unreadDenies}
                </span>
              </button>

              {/* Mock / Live Switch */}
              <button
                type="button"
                onClick={toggleMockMode}
                data-testid="mock-live-toggle"
                className={`inline-flex items-center gap-1.5 rounded border px-2.5 py-1 text-[11px] font-semibold transition ${
                  config.useMock
                    ? 'border-amber-400/70 bg-amber-500/20 text-amber-200 hover:bg-amber-500/30'
                    : 'border-emerald-500/60 bg-emerald-500/20 text-emerald-200 hover:bg-emerald-500/30'
                }`}
              >
                <Database className="h-3.5 w-3.5" />
                {config.useMock
                  ? 'Mock 模式'
                  : config.analyzerFallbackMock
                    ? 'Live + Analyzer Mock'
                    : 'Live 模式'}
              </button>

              {/* Settings Drawer Button */}
              <button
                type="button"
                onClick={() => {
                  setDraftConfig(config);
                  setConfigFormError(null);
                  setSettingsOpen(true);
                }}
                aria-label="连接配置"
                className="inline-flex items-center gap-1 rounded border border-slate-800 bg-slate-900 px-2.5 py-1 text-[11px] text-slate-200 hover:bg-slate-800"
              >
                <Settings2 className="h-3.5 w-3.5" />
                连接配置
              </button>
            </div>
          </div>
        </header>

        {/* Main Content */}
        <main
          className={`mx-auto w-full flex-1 ${
            hostContext?.embedded ? 'p-3' : 'max-w-[1480px] p-5'
          }`}
        >
          {isPoisoned && (
            <div
              role="alert"
              className="mb-4 flex items-center gap-2 rounded-lg border border-rose-400 bg-rose-100 px-4 py-3 text-xs font-semibold text-rose-950"
            >
              <AlertOctagon className="h-4 w-4 shrink-0 text-rose-700" />
              严重告警：dbox-server 策略引擎处于 Poisoned（HTTP 503 Fail-Closed）状态，当前拒绝所有未通过的决策请求，请立即排查后端持久化存储与策略状态。
            </div>
          )}

          {isStorageError && (
            <div
              role="alert"
              className="mb-4 flex items-center gap-2 rounded-lg border border-amber-400 bg-amber-50 px-4 py-3 text-xs font-semibold text-amber-950"
            >
              <AlertOctagon className="h-4 w-4 shrink-0 text-amber-700" />
              存储故障告警：dbox-server 报告 status=storage_error（HTTP 503），持久化审计或事件日志写入异常（Fail-Closed 模式），请立即检查磁盘空间与 redb 存储健康。
            </div>
          )}

          {!dboxOnline && !config.useMock && (
            <div className="mb-4 flex flex-wrap items-center justify-between gap-2 rounded-lg border border-rose-300 bg-rose-50 px-4 py-2.5 text-xs text-rose-900">
              <span>
                无法连接到 <code className="font-mono">{config.dboxBaseUrl}</code>（dbox-server）。请检查服务状态、管理员密钥 (Admin Key)，或切换至内置 Mock 模式。
              </span>
              <button
                type="button"
                onClick={toggleMockMode}
                className="rounded border border-rose-300 bg-white px-2.5 py-1 font-medium text-rose-800 hover:bg-rose-100"
              >
                切换至 Mock 模式
              </button>
            </div>
          )}

          {activePanel === 'panel1' ? (
            <Panel1Runtime
              client={client}
              activeTab={panel1Tab}
              onTabChange={(t) => {
                setPanel1Tab(t);
                if (t === 'audit') setUnreadDenies(0);
              }}
              hostConversationId={hostContext?.conversationId}
              livePolicy={livePolicy}
              draftSource={draftSource}
              onDraftChange={setDraftSource}
              onPolicyUpdated={async () => {
                const pol = await client.getPolicies();
                setLivePolicy(pol);
                setDraftSource(pol.source);
                setBoundAnalysis(null);
                setSpanDriftWarning(null);
                const h = await client.getDboxHealth();
                setDboxHealth(h);
              }}
              boundAnalysis={boundAnalysis}
              onAnalysisComplete={setBoundAnalysis}
              jumpTarget={jumpTarget}
              spanDriftWarning={spanDriftWarning}
              onClearSpanDriftWarning={() => setSpanDriftWarning(null)}
              onJumpToSpan={(span) => handleJumpToSpan(span)}
              onOpenPanel2WithDraft={() => {
                setPolicyTarget('draft');
                setActivePanel('panel2');
                setPanel2Tab('perimeter');
              }}
              auditAgentFilter={auditAgentFilter}
              onInspectAgentDenies={handleInspectAgentDenies}
              onNewDenyCount={handleNewDenyCount}
            />
          ) : (
            <Panel2Analyzer
              client={client}
              activeTab={panel2Tab}
              onTabChange={setPanel2Tab}
              policyTarget={policyTarget}
              onPolicyTargetChange={setPolicyTarget}
              livePolicy={livePolicy}
              draftSource={draftSource}
              analyzerUnavailable={analyzerUnavailable}
              onEnableAnalyzerFallbackMock={enableAnalyzerFallbackMock}
              onLocateSourceSpan={(span, findings, analyzedSource, sourceKind) =>
                handleJumpToSpan(span, findings, analyzedSource, sourceKind)
              }
              onFindingsSync={(findings, analyzedSource) =>
                setBoundAnalysis((prev) => ({
                  policyHash: hashText(analyzedSource),
                  modelHash: livePolicy?.model_hash || dboxHealth?.model_hash,
                  findings,
                  comparison:
                    prev && prev.policyHash === hashText(analyzedSource) ? prev.comparison : null,
                }))
              }
            />
          )}
        </main>

        {/* Connection Settings Drawer */}
        <Drawer
          open={settingsOpen}
          title="Grimsel 连接与数据源配置"
          subtitle="管理员密钥仅驻留当前会话内存/sessionStorage，绝不写入 localStorage；跨 Origin 切换自动清空旧凭证"
          widthClass="max-w-md"
          onClose={() => setSettingsOpen(false)}
        >
          <form
            onSubmit={(e) => {
              e.preventDefault();
              if (persistConfig(draftConfig)) {
                setSettingsOpen(false);
              }
            }}
            className="space-y-4 text-xs"
          >
            <div>
              <label className="mb-1 block font-medium text-slate-700">
                dbox-server API Base（默认 /api/dbox）
              </label>
              <input
                type="text"
                value={draftConfig.dboxBaseUrl}
                onChange={(e) => setDraftConfig({ ...draftConfig, dboxBaseUrl: e.target.value })}
                placeholder="/api/dbox 或 http://127.0.0.1:8080/v1"
                className="w-full rounded border border-slate-300 px-3 py-2 font-mono text-xs"
              />
            </div>

            <div>
              <label className="mb-1 block font-medium text-slate-700">
                analyzer-service API Base（默认 /api/analyzer）
              </label>
              <input
                type="text"
                value={draftConfig.analyzerBaseUrl}
                onChange={(e) => setDraftConfig({ ...draftConfig, analyzerBaseUrl: e.target.value })}
                placeholder="/api/analyzer 或 http://127.0.0.1:8081/v1/analyzer"
                className="w-full rounded border border-slate-300 px-3 py-2 font-mono text-xs"
              />
            </div>

            <div>
              <label className="mb-1 block font-medium text-slate-700">
                管理员密钥 (Admin Key，仅存会话内存)
              </label>
              <input
                type="password"
                value={draftConfig.adminToken}
                onChange={(e) => setDraftConfig({ ...draftConfig, adminToken: e.target.value })}
                placeholder="输入管理员密钥"
                className="w-full rounded border border-slate-300 px-3 py-2 font-mono text-xs"
              />
            </div>

            <div>
              <label className="mb-1 block font-medium text-slate-700">
                analyzer-service 鉴权密钥（可选，异源部署时独立鉴权）
              </label>
              <input
                type="password"
                value={draftConfig.analyzerApiToken}
                onChange={(e) => setDraftConfig({ ...draftConfig, analyzerApiToken: e.target.value })}
                placeholder="留空时仅同源复用管理员密钥，异源不透传"
                className="w-full rounded border border-slate-300 px-3 py-2 font-mono text-xs"
              />
            </div>

            {configFormError && (
              <div className="rounded border border-rose-200 bg-rose-50 px-3 py-2 text-rose-800">
                {configFormError}
              </div>
            )}

            <div className="space-y-2 rounded-lg border border-slate-200 bg-slate-50 p-3">
              <label className="flex items-start gap-2">
                <input
                  type="checkbox"
                  checked={draftConfig.useMock}
                  onChange={(e) => setDraftConfig({ ...draftConfig, useMock: e.target.checked })}
                  className="mt-0.5"
                />
                <span>
                  <strong className="text-slate-800">全量内置 Mock 模式</strong>
                  <span className="block text-[11px] text-slate-500">
                    无需启动后端，完整体验 SSE Deny 推流、Agent 资产、委托链、三层暴露矩阵与反例时间线。
                  </span>
                </span>
              </label>

              {!draftConfig.useMock && (
                <label className="flex items-start gap-2 border-t border-slate-200 pt-2">
                  <input
                    type="checkbox"
                    checked={draftConfig.analyzerFallbackMock}
                    onChange={(e) =>
                      setDraftConfig({ ...draftConfig, analyzerFallbackMock: e.target.checked })
                    }
                    className="mt-0.5"
                  />
                  <span>
                    <strong className="text-slate-800">仅 analyzer-service 回退 Mock</strong>
                    <span className="block text-[11px] text-slate-500">
                      dbox-server 保持 Live 直连，当 analyzer-service 尚未启动时单独为 Panel 2 提供 Mock 分析引擎。
                    </span>
                  </span>
                </label>
              )}
            </div>

            <div className="flex items-center justify-between pt-2">
              <button
                type="button"
                onClick={() =>
                  setDraftConfig({
                    dboxBaseUrl: '/api/dbox',
                    analyzerBaseUrl: '/api/analyzer',
                    adminToken: '',
                    analyzerApiToken: '',
                    useMock: false,
                    analyzerFallbackMock: false,
                  })
                }
                className="text-xs text-slate-500 hover:text-slate-800 hover:underline"
              >
                恢复默认同源前缀
              </button>
              <div className="flex gap-2">
                <button
                  type="button"
                  onClick={() => setSettingsOpen(false)}
                  className="rounded border border-slate-300 px-3 py-1.5 text-xs font-medium text-slate-700"
                >
                  取消
                </button>
                <button
                  type="submit"
                  className="inline-flex items-center gap-1 rounded bg-slate-900 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-slate-800"
                >
                  <ShieldCheck className="h-3.5 w-3.5" />
                  保存并应用
                </button>
              </div>
            </div>
          </form>
        </Drawer>
      </div>
    </ErrorBoundary>
  );
}
