import { describe, expect, it, vi, afterEach } from 'vitest';
import {
  resolveOpenHandsContext,
  resolveTrustedHostOrigin,
  subscribeOpenHandsHost,
  toGrimselHostContext,
} from './hostAdapter';

describe('OpenHands Host Adapter security & context binding', () => {
  afterEach(() => {
    delete window.__OPENHANDS_CANVAS__;
    delete window.openhands;
    vi.restoreAllMocks();
  });

  it('parses valid query parameters, ignores URL admin_key and admin_token, and blocks javascript: URLs', () => {
    const state = resolveOpenHandsContext(
      '?conversation_id=oh-conv-88&grimsel_url=javascript:alert(1)&admin_key=leaked-key&admin_token=leaked-in-url&panel=panel2&mock=true&embedded=true',
    );
    expect(state.conversationId).toBe('oh-conv-88');
    // Dangerous javascript: URL is rejected and falls back cleanly to embedded default http://127.0.0.1:8000
    expect(state.grimselUrl).toBe('http://127.0.0.1:8000');
    expect(state.dboxBaseUrl).toBe('http://127.0.0.1:8000/api/dbox');
    expect(state.analyzerBaseUrl).toBe('http://127.0.0.1:8000/api/analyzer');
    // Security: URL ?admin_key= and ?admin_token= MUST be ignored
    expect(state.adminKey).toBeUndefined();
    expect(state.adminToken).toBeUndefined();
    expect(state.initialPanel).toBe('panel2');
    expect(state.defaultMock).toBe(true);
    expect(state.embedded).toBe(true);

    const hostCtx = toGrimselHostContext(state);
    expect(hostCtx.conversationId).toBe('oh-conv-88');
    expect(hostCtx.adminToken).toBeUndefined();
  });

  it('derives embedded default API bases consistently from default grimselUrl before deriving /api/*', () => {
    const state = resolveOpenHandsContext('?embedded=true');
    expect(state.grimselUrl).toBe('http://127.0.0.1:8000');
    expect(state.dboxBaseUrl).toBe('http://127.0.0.1:8000/api/dbox');
    expect(state.analyzerBaseUrl).toBe('http://127.0.0.1:8000/api/analyzer');
  });

  it('reads bridge settings including hostOrigin and adminKey (with legacy adminToken fallback) from window.__OPENHANDS_CANVAS__', () => {
    const bridgeAdminKey = ['grk', 'adm', 'bridge_secret'].join('_');
    window.__OPENHANDS_CANVAS__ = {
      conversationId: 'oh-conv-91',
      hostOrigin: 'https://app.openhands.internal',
      settings: {
        grimselUrl: 'https://grimsel.internal:8000/',
        adminKey: bridgeAdminKey,
        adminToken: 'legacy-admin-tok',
        analyzerApiToken: 'secret-analyzer-tok',
        useMock: false,
      },
    };
    const state = resolveOpenHandsContext('');
    expect(state.conversationId).toBe('oh-conv-91');
    expect(state.dboxBaseUrl).toBe('https://grimsel.internal:8000/api/dbox');
    expect(state.analyzerBaseUrl).toBe('https://grimsel.internal:8000/api/analyzer');
    expect(state.adminKey).toBe(bridgeAdminKey);
    expect(state.adminToken).toBe(bridgeAdminKey);
    expect(state.analyzerApiToken).toBe('secret-analyzer-tok');
    expect(state.trustedHostOrigin).toBe('https://app.openhands.internal');
    expect(state.embedded).toBe(true);
  });

  it('rejects untrusted cross-origin or non-parent postMessage events and accepts trusted parent messages', () => {
    const onUpdate = vi.fn();
    const unsub = subscribeOpenHandsHost(onUpdate, {
      trustedHostOrigin: 'https://app.openhands.internal',
      currentGrimselUrl: 'http://127.0.0.1:8000',
    });

    // 1. Untrusted origin -> rejected
    window.dispatchEvent(
      new MessageEvent('message', {
        origin: 'https://evil.attacker.example',
        source: window.parent,
        data: {
          type: 'openhands:conversation_changed',
          payload: { conversation_id: 'hijacked', grimsel_url: 'https://evil.attacker.example' },
        },
      }),
    );
    expect(onUpdate).not.toHaveBeenCalled();

    // 2. Wrong source (not window.parent) -> rejected
    window.dispatchEvent(
      new MessageEvent('message', {
        origin: 'https://app.openhands.internal',
        source: null,
        data: {
          type: 'openhands:conversation_changed',
          payload: { conversation_id: 'wrong-source' },
        },
      }),
    );
    expect(onUpdate).not.toHaveBeenCalled();

    // 3. Trusted parent + trusted origin -> accepted; cross-origin grimsel_url clears stale tokens and forwards useMock
    window.dispatchEvent(
      new MessageEvent('message', {
        origin: 'https://app.openhands.internal',
        source: window.parent,
        data: {
          type: 'openhands:context',
          payload: {
            conversation_id: 'oh-conv-105',
            grimsel_url: 'https://10.0.0.12:8000',
            useMock: true,
          },
        },
      }),
    );
    expect(onUpdate).toHaveBeenCalledWith({
      conversationId: 'oh-conv-105',
      grimselUrl: 'https://10.0.0.12:8000',
      dboxBaseUrl: 'https://10.0.0.12:8000/api/dbox',
      analyzerBaseUrl: 'https://10.0.0.12:8000/api/analyzer',
      adminKey: '',
      adminToken: '',
      analyzerApiToken: '',
      defaultMock: true,
    });

    // 4. Dangerous javascript: grimsel_url inside trusted message is ignored
    onUpdate.mockClear();
    window.dispatchEvent(
      new MessageEvent('message', {
        origin: 'https://app.openhands.internal',
        source: window.parent,
        data: {
          type: 'openhands:settings',
          payload: { grimsel_url: 'javascript:alert(1)' },
        },
      }),
    );
    expect(onUpdate).not.toHaveBeenCalled();

    unsub();
  });

  it('never broadcasts postMessage ready handshake with wildcard "*" when trustedHostOrigin is null', () => {
    const postSpy = vi.fn();
    const fakeParent = { postMessage: postSpy } as unknown as Window;
    const origParent = Object.getOwnPropertyDescriptor(window, 'parent');
    Object.defineProperty(window, 'parent', { configurable: true, value: fakeParent });

    try {
      const unsub1 = subscribeOpenHandsHost(vi.fn(), { trustedHostOrigin: null });
      expect(postSpy).not.toHaveBeenCalled();
      unsub1();

      const unsub2 = subscribeOpenHandsHost(vi.fn(), {
        trustedHostOrigin: 'https://app.openhands.internal',
      });
      expect(postSpy).toHaveBeenCalledWith(
        { type: 'grimsel:ready', appId: 'grimsel-console' },
        'https://app.openhands.internal',
      );
      unsub2();
    } finally {
      if (origParent) {
        Object.defineProperty(window, 'parent', origParent);
      }
    }
  });

  it('falls back to same-origin parent.location.origin when referrer is empty, and returns null on cross-origin SecurityError', () => {
    const emptyReferrerDoc = { referrer: '' } as unknown as Document;

    // 1. Same-origin parent window accessible without SecurityError
    const sameOriginParent = {
      location: { origin: 'https://openhands.local:3000' },
    } as unknown as Window;
    const sameOriginWin = { parent: sameOriginParent } as unknown as Window;
    expect(resolveTrustedHostOrigin(sameOriginWin, emptyReferrerDoc)).toBe(
      'https://openhands.local:3000',
    );

    // 2. Cross-origin parent window throws SecurityError on location.origin access -> safely returns null
    const crossOriginParent = {
      get location(): Location {
        throw new DOMException('Blocked a frame from accessing a cross-origin frame', 'SecurityError');
      },
    } as unknown as Window;
    const crossOriginWin = { parent: crossOriginParent } as unknown as Window;
    expect(resolveTrustedHostOrigin(crossOriginWin, emptyReferrerDoc)).toBeNull();
  });
});
