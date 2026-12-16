import type * as Monaco from 'monaco-editor';
import type { DefectFinding } from '../types/api';

export const DOGWOOD_LANGUAGE_ID = 'dogwood';

let registered = false;

export function registerDogwoodLanguage(monaco: typeof Monaco): void {
  if (registered) return;
  registered = true;

  monaco.languages.register({
    id: DOGWOOD_LANGUAGE_ID,
    extensions: ['.dw', '.cedar'],
    aliases: ['Dogwood', 'dogwood'],
  });

  monaco.languages.setLanguageConfiguration(DOGWOOD_LANGUAGE_ID, {
    comments: {
      lineComment: '//',
    },
    brackets: [
      ['{', '}'],
      ['[', ']'],
      ['(', ')'],
    ],
    autoClosingPairs: [
      { open: '{', close: '}' },
      { open: '[', close: ']' },
      { open: '(', close: ')' },
      { open: '"', close: '"' },
    ],
  });

  monaco.languages.setMonarchTokensProvider(DOGWOOD_LANGUAGE_ID, {
    keywords: [
      'permit',
      'forbid',
      'when',
      'unless',
      'temporal',
      'within',
      'formerly',
      'previous',
      'since',
      'count',
      'sum',
      'exists',
      'has',
      'in',
      'is',
      'like',
      'if',
      'then',
      'else',
      'true',
      'false',
    ],
    builtins: ['principal', 'action', 'resource', 'context', 'dbox', 'input', 'delegation'],
    operators: ['==', '!=', '<=', '>=', '<', '>', '&&', '||', '!', '::'],
    tokenizer: {
      root: [
        [/\/\/.*$/, 'comment'],
        [/@[a-zA-Z_][\w-]*/, 'annotation'],
        [/"([^"\\]|\\.)*"/, 'string'],
        [/\b\d+(\.\d+)?(ns|us|ms|s|m|h|d)?\b/, 'number'],
        [/[A-Z][a-zA-Z0-9_]*::/, 'type.identifier'],
        [
          /[a-zA-Z_][\w]*/,
          {
            cases: {
              '@keywords': 'keyword',
              '@builtins': 'variable.predefined',
              '@default': 'identifier',
            },
          },
        ],
        [/[{}()[\]]/, '@brackets'],
        [/==|!=|<=|>=|&&|\|\||::|[<>!]/, 'operator'],
        [/[;,.:]/, 'delimiter'],
      ],
    },
  });

  monaco.editor.defineTheme('grimsel-slate', {
    base: 'vs',
    inherit: true,
    rules: [
      { token: 'keyword', foreground: '1D4ED8', fontStyle: 'bold' },
      { token: 'annotation', foreground: '7C3AED', fontStyle: 'bold' },
      { token: 'variable.predefined', foreground: '0F766E' },
      { token: 'type.identifier', foreground: 'B45309' },
      { token: 'string', foreground: '15803D' },
      { token: 'number', foreground: 'C2410C' },
      { token: 'comment', foreground: '64748B', fontStyle: 'italic' },
    ],
    colors: {
      'editor.background': '#FFFFFF',
      'editor.lineHighlightBackground': '#F1F5F9',
      'editorGutter.background': '#F8FAFC',
      'editorLineNumber.foreground': '#94A3B8',
      'editorLineNumber.activeForeground': '#334155',
    },
  });
}

export function findingsToMonacoMarkers(
  monaco: typeof Monaco,
  findings: DefectFinding[],
): Monaco.editor.IMarkerData[] {
  return findings
    .filter((f) => Boolean(f.span))
    .map((f) => {
      const span = f.span!;
      const severity =
        f.severity === 'high'
          ? monaco.MarkerSeverity.Error
          : f.severity === 'medium'
            ? monaco.MarkerSeverity.Warning
            : monaco.MarkerSeverity.Info;
      return {
        severity,
        source: 'grimsel-analyzer',
        code: f.kind,
        message: `[${f.kind}]${f.policy_id ? ` (${f.policy_id})` : ''} ${f.message}`,
        startLineNumber: Math.max(1, span.start_line),
        startColumn: Math.max(1, span.start_col),
        endLineNumber: Math.max(1, span.end_line),
        endColumn: Math.max(2, span.end_col),
      };
    });
}
