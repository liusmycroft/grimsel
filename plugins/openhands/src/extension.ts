import { StrictMode, createElement } from 'react';
import { createRoot } from 'react-dom/client';
import './index.css';
import { CanvasConsolePage } from './CanvasConsolePage';
import { ConversationRuntimePanel } from './ConversationRuntimePanel';
import type {
  CanvasDisposer,
  CanvasExtensionHost,
} from './extensionConfig';

export {
  CONFIG_STORAGE_KEY,
  DEFAULT_GATEWAY_ANALYZER_BASE,
  DEFAULT_GATEWAY_DBOX_BASE,
  DEFAULT_LOCAL_GRIMSEL_URL,
  loadExtensionConfig,
  matchesConversationId,
  parseStoredConfigRaw,
  parseStoredConfigRawStrict,
  readExtensionConfig,
  resolveExtensionConfig,
  sanitizeConversationKey,
  saveExtensionConfig,
  toExtensionConnectionConfig,
  toExtensionHostContext,
} from './extensionConfig';

export type {
  CanvasConversationPanelMountContext,
  CanvasConversationPanelRegistration,
  CanvasDisposer,
  CanvasExtensionHost,
  CanvasExtensionStorage,
  CanvasPageMountContext,
  CanvasStoredConfig,
  ReadStoredConfigResult,
  ResolvedExtensionConfig,
  SaveExtensionConfigResult,
} from './extensionConfig';

const STYLESHEET_ATTR = 'data-grimsel-canvas-css';
let activeStyleRefs = 0;

function acquireExtensionStylesheet(): () => void {
  if (typeof document === 'undefined' || !document.head) {
    return () => {};
  }
  activeStyleRefs += 1;

  let link = document.head.querySelector<HTMLLinkElement>(`link[${STYLESHEET_ATTR}="true"]`);
  if (!link) {
    try {
      const cssHref = new URL(/* @vite-ignore */ './extension.css', import.meta.url).href;
      link = document.createElement('link');
      link.rel = 'stylesheet';
      link.href = cssHref;
      link.setAttribute(STYLESHEET_ATTR, 'true');
      document.head.appendChild(link);
    } catch {
      // Ignore environments without standard URL resolution for import.meta.url
    }
  }

  let released = false;
  return () => {
    if (released) return;
    released = true;
    activeStyleRefs = Math.max(0, activeStyleRefs - 1);
    if (activeStyleRefs === 0 && typeof document !== 'undefined' && document.head) {
      const el = document.head.querySelector(`link[${STYLESHEET_ATTR}="true"]`);
      el?.parentNode?.removeChild(el);
    }
  };
}

/**
 * OpenHands Native Canvas Extension entrypoint (schema_version 1, host API version "1").
 */
export function activate(host: CanvasExtensionHost): CanvasDisposer {
  const releaseStylesheet = acquireExtensionStylesheet();
  const activeMounts = new Set<CanvasDisposer>();

  const trackRootMount = (
    container: HTMLElement,
    element: ReturnType<typeof createElement>,
  ): CanvasDisposer => {
    const root = createRoot(container);
    let disposed = false;
    const dispose: CanvasDisposer = () => {
      if (disposed) return;
      disposed = true;
      activeMounts.delete(dispose);
      root.unmount();
    };
    activeMounts.add(dispose);
    root.render(createElement(StrictMode, null, element));
    return dispose;
  };

  const disposePage = host.registerPage('console', ({ container, path, navigate }) =>
    trackRootMount(
      container,
      createElement(CanvasConsolePage, { host, path, navigate }),
    ),
  );

  const disposePanel = host.registerConversationPanel?.({
    id: 'grimsel-runtime',
    title: 'Grimsel',
    mount: ({ container, conversationId, navigate }) =>
      trackRootMount(
        container,
        createElement(ConversationRuntimePanel, { host, conversationId, navigate }),
      ),
  });

  let extensionDisposed = false;
  return () => {
    if (extensionDisposed) return;
    extensionDisposed = true;

    if (typeof disposePanel === 'function') {
      disposePanel();
    }
    if (typeof disposePage === 'function') {
      disposePage();
    }
    for (const unmount of Array.from(activeMounts)) {
      unmount();
    }
    releaseStylesheet();
  };
}
