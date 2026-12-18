import { useEffect, useMemo, useState } from 'react';
import { Check, ExternalLink, Link2, Settings2 } from 'lucide-react';
import { GrimselConsole } from '@grimsel-web/components/GrimselConsole';
import { ErrorBoundary } from '@grimsel-web/components/common/ErrorBoundary';
import { validateHttpUrl } from '@grimsel-web/lib/urlValidation';
import {
  DEFAULT_LOCAL_GRIMSEL_URL,
  loadExtensionConfig,
  resolveExtensionConfig,
  saveExtensionConfig,
  toExtensionHostContext,
  type CanvasExtensionHost,
  type CanvasStoredConfig,
} from './extensionConfig';

export interface CanvasConsolePageProps {
  host: CanvasExtensionHost;
  path?: string;
  navigate?: (path: string) => void;
}

export function CanvasConsolePage({ host, path }: CanvasConsolePageProps) {
  const [stored, setStored] = useState<CanvasStoredConfig>({});
  const [storageReady, setStorageReady] = useState(!host.storage?.get);
  const [editorOpen, setEditorOpen] = useState(false);
  const [draftGrimselUrl, setDraftGrimselUrl] = useState('');
  const [draftUseMock, setDraftUseMock] = useState(false);
  const [saveError, setSaveError] = useState<string | null>(null);
  const [saveRetryable, setSaveRetryable] = useState(false);
  const [savedNotice, setSavedNotice] = useState(false);

  useEffect(() => {
    let cancelled = false;
    if (!host.storage?.get) {
      setStorageReady(true);
      return;
    }
    void loadExtensionConfig(host.storage).then((loaded) => {
      if (cancelled) return;
      setStored(loaded);
      setStorageReady(true);
    });
    return () => {
      cancelled = true;
    };
  }, [host.storage]);

  const resolved = useMemo(
    () => resolveExtensionConfig(stored, { host, path }),
    [stored, host, path],
  );

  const openEditor = () => {
    setDraftGrimselUrl(resolved.grimselUrl);
    setDraftUseMock(resolved.useMock);
    setSaveError(null);
    setSaveRetryable(false);
    setSavedNotice(false);
    setEditorOpen((prev) => !prev);
  };

  const performSave = async () => {
    setSaveError(null);
    setSaveRetryable(false);
    setSavedNotice(false);

    const trimmed = draftGrimselUrl.trim();
    const nextInput: CanvasStoredConfig = {
      grimselUrl: trimmed || '/',
      useMock: draftUseMock,
    };

    const result = await saveExtensionConfig(host.storage, nextInput, stored);
    if (!result.ok) {
      setSaveError(result.error);
      setSaveRetryable(result.retryable);
      return;
    }
    setStored(result.config);
    setSavedNotice(true);
    setEditorOpen(false);
  };

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    await performSave();
  };

  const safeExternalHref =
    resolved.grimselUrl !== '/' && validateHttpUrl(resolved.grimselUrl).valid
      ? resolved.grimselUrl
      : null;

  return (
    <ErrorBoundary fallbackTitle="Grimsel Canvas Extension 渲染异常">
      <div
        className="flex min-h-screen flex-col bg-slate-50 text-slate-900"
        data-testid="grimsel-canvas-console-page"
      >
        <div className="border-b border-slate-200 bg-slate-100 px-3 py-1.5 text-[11px] text-slate-700">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-2">
              <span className="inline-flex items-center gap-1 font-semibold text-slate-900">
                <Link2 className="h-3.5 w-3.5 text-blue-600" />
                OpenHands Canvas Extension
              </span>
              <span className="rounded bg-white px-2 py-0.5 font-mono text-slate-700 ring-1 ring-slate-200">
                {host.extension?.name || 'grimsel'}@{host.extension?.version || '0.1.0'}
              </span>
              {host.backend?.kind && (
                <span className="rounded bg-slate-200/70 px-1.5 py-0.5 font-mono text-[10px] text-slate-600">
                  backend: {host.backend.kind}
                  {host.backend.id ? ` (${host.backend.id})` : ''}
                </span>
              )}
              <span className="font-mono text-slate-500" data-testid="canvas-gateway-url">
                gateway: {resolved.dboxBaseUrl}
              </span>
              {savedNotice && (
                <span className="inline-flex items-center gap-1 text-emerald-700">
                  <Check className="h-3 w-3" />
                  已保存
                </span>
              )}
            </div>

            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={openEditor}
                data-testid="canvas-endpoint-toggle"
                className="inline-flex items-center gap-1 rounded border border-slate-300 bg-white px-2 py-0.5 text-[11px] font-medium text-slate-700 hover:bg-slate-50"
              >
                <Settings2 className="h-3 w-3" />
                端点设置
              </button>
              {safeExternalHref && (
                <a
                  href={safeExternalHref}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex items-center gap-1 font-medium text-blue-700 hover:underline"
                >
                  独立控制台
                  <ExternalLink className="h-3 w-3" />
                </a>
              )}
            </div>
          </div>

          {editorOpen && (
            <form
              onSubmit={(e) => void handleSave(e)}
              className="mt-2 flex flex-wrap items-end gap-2 rounded border border-slate-200 bg-white p-2.5"
              data-testid="canvas-endpoint-form"
            >
              <div className="min-w-[240px] flex-1">
                <label className="mb-1 block text-[11px] font-medium text-slate-700">
                  Grimsel URL（支持同源网关 <code className="font-mono">/</code> 或本机配对地址）
                </label>
                <input
                  type="text"
                  aria-label="Grimsel URL"
                  value={draftGrimselUrl}
                  onChange={(e) => setDraftGrimselUrl(e.target.value)}
                  placeholder="http://127.0.0.1:8000 或 /"
                  className="w-full rounded border border-slate-300 px-2.5 py-1 font-mono text-xs"
                />
              </div>

              <div className="flex items-center gap-1.5">
                <button
                  type="button"
                  onClick={() => setDraftGrimselUrl('/')}
                  className="rounded border border-slate-200 bg-slate-50 px-2 py-1 text-[11px] text-slate-700 hover:bg-slate-100"
                >
                  网关代理 (/api/dbox)
                </button>
                <button
                  type="button"
                  onClick={() => setDraftGrimselUrl(DEFAULT_LOCAL_GRIMSEL_URL)}
                  className="rounded border border-slate-200 bg-slate-50 px-2 py-1 text-[11px] text-slate-700 hover:bg-slate-100"
                >
                  本机 ({DEFAULT_LOCAL_GRIMSEL_URL})
                </button>
              </div>

              <label className="inline-flex items-center gap-1.5 text-[11px] text-slate-700">
                <input
                  type="checkbox"
                  checked={draftUseMock}
                  onChange={(e) => setDraftUseMock(e.target.checked)}
                />
                Mock 模式
              </label>

              <button
                type="submit"
                className="rounded bg-blue-600 px-3 py-1 text-[11px] font-semibold text-white hover:bg-blue-700"
              >
                保存配置
              </button>

              {saveError && (
                <div
                  className="flex w-full flex-wrap items-center justify-between gap-2 rounded border border-rose-200 bg-rose-50 px-2.5 py-1.5 text-[11px] text-rose-700"
                  role="alert"
                  data-testid="canvas-settings-error"
                >
                  <span>{saveError}</span>
                  {saveRetryable && (
                    <button
                      type="button"
                      data-testid="canvas-settings-retry"
                      onClick={() => void performSave()}
                      className="rounded border border-rose-300 bg-white px-2 py-0.5 text-[11px] font-medium text-rose-700 hover:bg-rose-100"
                    >
                      重试保存
                    </button>
                  )}
                </div>
              )}
            </form>
          )}
        </div>

        <div className="flex-1">
          {storageReady ? (
            <GrimselConsole hostContext={toExtensionHostContext(resolved)} />
          ) : (
            <div className="flex items-center justify-center p-8 text-xs text-slate-500">
              正在加载 Grimsel 扩展配置…
            </div>
          )}
        </div>
      </div>
    </ErrorBoundary>
  );
}
