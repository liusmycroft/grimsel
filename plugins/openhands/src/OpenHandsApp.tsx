import { useEffect, useState } from 'react';
import { ExternalLink, Link2 } from 'lucide-react';
import { GrimselConsole } from '@grimsel-web/components/GrimselConsole';
import { ErrorBoundary } from '@grimsel-web/components/common/ErrorBoundary';
import { validateHttpUrl } from '@grimsel-web/lib/urlValidation';
import {
  resolveOpenHandsContext,
  subscribeOpenHandsHost,
  toGrimselHostContext,
  type OpenHandsHostState,
} from './hostAdapter';

export function OpenHandsApp() {
  const [hostState, setHostState] = useState<OpenHandsHostState>(() => resolveOpenHandsContext());

  useEffect(() => {
    return subscribeOpenHandsHost(
      (patch) => {
        setHostState((prev) => ({ ...prev, ...patch }));
      },
      {
        trustedHostOrigin: hostState.trustedHostOrigin,
        currentGrimselUrl: hostState.grimselUrl,
      },
    );
  }, [hostState.trustedHostOrigin]);

  const safeHref = validateHttpUrl(hostState.grimselUrl).valid ? hostState.grimselUrl : '#';

  return (
    <ErrorBoundary fallbackTitle="Grimsel OpenHands 插件渲染异常">
      <div className="flex min-h-screen flex-col">
        {/* Lightweight OpenHands Canvas Host Context Bar */}
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 bg-slate-100 px-3 py-1.5 text-[11px] text-slate-700">
          <div className="flex flex-wrap items-center gap-2">
            <span className="inline-flex items-center gap-1 font-semibold text-slate-900">
              <Link2 className="h-3.5 w-3.5 text-blue-600" />
              OpenHands Agent Canvas App
            </span>
            <span className="rounded bg-white px-2 py-0.5 font-mono text-slate-700 ring-1 ring-slate-200">
              conversation_id: {hostState.conversationId || '未绑定（全部会话）'}
            </span>
            <span className="font-mono text-slate-500">gateway: {hostState.dboxBaseUrl}</span>
          </div>

          {safeHref !== '#' && (
            <a
              href={safeHref}
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-1 font-medium text-blue-700 hover:underline"
            >
              打开独立控制台
              <ExternalLink className="h-3 w-3" />
            </a>
          )}
        </div>

        <div className="flex-1">
          <GrimselConsole hostContext={toGrimselHostContext(hostState)} />
        </div>
      </div>
    </ErrorBoundary>
  );
}
