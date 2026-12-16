import { useEffect, useRef, useState } from 'react';
import Editor, { DiffEditor, loader } from '@monaco-editor/react';
import type * as Monaco from 'monaco-editor';
import {
  DOGWOOD_LANGUAGE_ID,
  findingsToMonacoMarkers,
  registerDogwoodLanguage,
} from '../../lib/monacoDogwood';
import type { DefectFinding, SourceSpan } from '../../types/api';

const isTestEnv =
  typeof navigator !== 'undefined' && navigator.userAgent.toLowerCase().includes('jsdom');

let monacoInitPromise: Promise<typeof Monaco> | null = null;
let cachedWorkerBlobUrl: string | null = null;

function ensureLocalMonaco(): Promise<typeof Monaco> {
  if (!monacoInitPromise) {
    // Cache a single no-op worker Blob URL so repeated editor mounts never leak Blob URLs.
    const globalSelf = globalThis as unknown as {
      MonacoEnvironment?: { getWorker: () => Worker };
    };
    if (!globalSelf.MonacoEnvironment && typeof Blob !== 'undefined' && typeof Worker !== 'undefined') {
      globalSelf.MonacoEnvironment = {
        getWorker: () => {
          if (!cachedWorkerBlobUrl) {
            const blob = new Blob(['self.onmessage = function() {};'], {
              type: 'application/javascript',
            });
            cachedWorkerBlobUrl = URL.createObjectURL(blob);
          }
          return new Worker(cachedWorkerBlobUrl);
        },
      };
    }
    monacoInitPromise = import('monaco-editor/esm/vs/editor/editor.api').then((mod) => {
      const api = mod as unknown as typeof Monaco;
      loader.config({ monaco: api });
      return api;
    });
  }
  return monacoInitPromise;
}

export interface JumpSpanTarget {
  span: SourceSpan;
  seq: number;
}

export function DogwoodCodeEditor({
  value,
  onChange,
  findings = [],
  jumpTarget,
  readOnly = false,
  language = DOGWOOD_LANGUAGE_ID,
  height = '460px',
}: {
  value: string;
  onChange?: (next: string) => void;
  findings?: DefectFinding[];
  jumpTarget?: JumpSpanTarget | null;
  readOnly?: boolean;
  language?: string;
  height?: string;
}) {
  const [monacoReady, setMonacoReady] = useState(false);
  const editorRef = useRef<Monaco.editor.IStandaloneCodeEditor | null>(null);
  const monacoRef = useRef<typeof Monaco | null>(null);
  const decorationsRef = useRef<string[]>([]);

  useEffect(() => {
    if (isTestEnv) return;
    let cancelled = false;
    void ensureLocalMonaco().then(() => {
      if (!cancelled) setMonacoReady(true);
    });
    return () => {
      cancelled = true;
    };
  }, []);

  useEffect(() => {
    const editor = editorRef.current;
    const monaco = monacoRef.current;
    if (!editor || !monaco) return;
    const model = editor.getModel();
    if (!model) return;
    const markers = findingsToMonacoMarkers(monaco, findings);
    monaco.editor.setModelMarkers(model, 'grimsel-analyzer', markers);
  }, [findings, value]);

  useEffect(() => {
    if (!jumpTarget?.span) return;
    const editor = editorRef.current;
    const monaco = monacoRef.current;
    if (!editor || !monaco) return;
    const { start_line, start_col, end_line, end_col } = jumpTarget.span;
    const range = new monaco.Range(
      Math.max(1, start_line),
      Math.max(1, start_col),
      Math.max(1, end_line),
      Math.max(2, end_col),
    );
    editor.revealRangeInCenter(range);
    editor.setSelection(range);
    editor.focus();
    decorationsRef.current = editor.deltaDecorations(decorationsRef.current, [
      {
        range,
        options: {
          isWholeLine: true,
          className: 'bg-amber-100/70',
          glyphMarginClassName: 'bg-rose-500 rounded-full',
        },
      },
    ]);
  }, [jumpTarget]);

  if (isTestEnv) {
    return (
      <div className="relative" style={{ height }}>
        <textarea
          aria-label="Dogwood Policy Editor"
          readOnly={readOnly}
          value={value}
          onChange={(e) => onChange?.(e.target.value)}
          className="h-full w-full resize-none rounded border border-slate-200 bg-white p-3 font-mono text-xs text-slate-900 focus:border-blue-500 focus:outline-none"
        />
        {jumpTarget?.span && (
          <div className="absolute right-2 top-2 rounded bg-amber-100 px-2 py-0.5 text-[11px] text-amber-900">
            L{jumpTarget.span.start_line}:{jumpTarget.span.start_col}
          </div>
        )}
      </div>
    );
  }

  return (
    <div className="overflow-hidden rounded border border-slate-200 bg-white" style={{ height }}>
      {!monacoReady ? (
        <div className="flex h-full items-center justify-center text-xs text-slate-400">
          正在加载 Dogwood Monaco 编辑器...
        </div>
      ) : (
        <Editor
          height={height}
          language={language}
          theme="grimsel-slate"
          value={value}
          onChange={(v) => onChange?.(v ?? '')}
          beforeMount={(monaco) => {
            registerDogwoodLanguage(monaco);
          }}
          onMount={(editor, monaco) => {
            editorRef.current = editor;
            monacoRef.current = monaco;
            const model = editor.getModel();
            if (model && findings.length > 0) {
              monaco.editor.setModelMarkers(
                model,
                'grimsel-analyzer',
                findingsToMonacoMarkers(monaco, findings),
              );
            }
          }}
          options={{
            readOnly,
            minimap: { enabled: false },
            fontSize: 13,
            lineHeight: 20,
            scrollBeyondLastLine: false,
            automaticLayout: true,
            glyphMargin: true,
            tabSize: 4,
            wordWrap: 'on',
          }}
        />
      )}
    </div>
  );
}

export function DogwoodDiffEditor({
  original,
  modified,
  height = '420px',
}: {
  original: string;
  modified: string;
  height?: string;
}) {
  const [monacoReady, setMonacoReady] = useState(false);

  useEffect(() => {
    if (isTestEnv) return;
    let cancelled = false;
    void ensureLocalMonaco().then(() => {
      if (!cancelled) setMonacoReady(true);
    });
    return () => {
      cancelled = true;
    };
  }, []);

  if (isTestEnv) {
    return (
      <div className="grid grid-cols-2 gap-2" style={{ height }}>
        <pre className="overflow-auto rounded border border-slate-200 bg-slate-50 p-2 font-mono text-xs">
          {original}
        </pre>
        <pre className="overflow-auto rounded border border-slate-200 bg-slate-50 p-2 font-mono text-xs">
          {modified}
        </pre>
      </div>
    );
  }

  return (
    <div className="overflow-hidden rounded border border-slate-200 bg-white" style={{ height }}>
      {!monacoReady ? (
        <div className="flex h-full items-center justify-center text-xs text-slate-400">
          正在加载 Diff 对比视图...
        </div>
      ) : (
        <DiffEditor
          height={height}
          language={DOGWOOD_LANGUAGE_ID}
          theme="grimsel-slate"
          original={original}
          modified={modified}
          beforeMount={(monaco) => {
            registerDogwoodLanguage(monaco);
          }}
          options={{
            readOnly: true,
            minimap: { enabled: false },
            fontSize: 12,
            scrollBeyondLastLine: false,
            automaticLayout: true,
            renderSideBySide: true,
          }}
        />
      )}
    </div>
  );
}
