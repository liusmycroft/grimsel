import type * as Monaco from 'monaco-editor';
import type { DefectFinding } from '../types/api';

export const DOGWOOD_LANGUAGE_ID = 'dogwood';

export interface DogwoodCompletionSpec {
  label: string;
  insertText: string;
  detail: string;
  documentation: string;
  isSnippet?: boolean;
}

/**
 * Authoritative completion catalog aligned with `DboxCtx`, `DboxDelegation`, and `DboxTransition`
 * in `crates/dbox-server/src/schema.rs` (zero opaque flow-gate attributes).
 */
export const DOGWOOD_COMPLETION_ITEMS: DogwoodCompletionSpec[] = [
  {
    label: 'context.dbox.direct_roles',
    insertText: 'context.dbox.direct_roles',
    detail: 'Set<String>',
    documentation: 'Principal direct role bindings intersected with Agent Key allowed roles (non-inherited).',
  },
  {
    label: 'context.dbox.conf',
    insertText: 'context.dbox.conf',
    detail: 'Set<String>',
    documentation: 'Full fine-grained confidentiality tags carried by the principal across active tasks.',
  },
  {
    label: 'context.dbox.integ',
    insertText: 'context.dbox.integ',
    detail: 'Set<String>',
    documentation: 'Full fine-grained integrity defect tags carried by the principal across active tasks.',
  },
  {
    label: 'context.dbox.conf_classes',
    insertText: 'context.dbox.conf_classes',
    detail: 'Set<String>',
    documentation: 'Normalized two-segment confidentiality classes for the principal (e.g. secret:env, secret:cred).',
  },
  {
    label: 'context.dbox.integ_classes',
    insertText: 'context.dbox.integ_classes',
    detail: 'Set<String>',
    documentation: 'Normalized two-segment integrity defect classes for the principal (e.g. untrusted:mcp).',
  },
  {
    label: 'context.dbox.payload_conf',
    insertText: 'context.dbox.payload_conf',
    detail: 'Set<String>',
    documentation: 'Effective fine-grained confidentiality tags carried by the outbound request payload.',
  },
  {
    label: 'context.dbox.payload_integ',
    insertText: 'context.dbox.payload_integ',
    detail: 'Set<String>',
    documentation: 'Effective fine-grained integrity defect tags carried by the outbound request payload.',
  },
  {
    label: 'context.dbox.payload_conf_classes',
    insertText: 'context.dbox.payload_conf_classes',
    detail: 'Set<String>',
    documentation: 'Normalized confidentiality classes carried by the outbound payload; pair with positive containsAll.',
  },
  {
    label: 'context.dbox.payload_integ_classes',
    insertText: 'context.dbox.payload_integ_classes',
    detail: 'Set<String>',
    documentation: 'Normalized integrity defect classes carried by the outbound payload.',
  },
  {
    label: 'context.dbox.res_conf',
    insertText: 'context.dbox.res_conf',
    detail: 'Set<String> (optional)',
    documentation: 'Current confidentiality tags stored on the target resource object.',
  },
  {
    label: 'context.dbox.res_integ',
    insertText: 'context.dbox.res_integ',
    detail: 'Set<String> (optional)',
    documentation: 'Current integrity defect tags stored on the target resource object.',
  },
  {
    label: 'context.dbox.res_tags',
    insertText: 'context.dbox.res_tags',
    detail: 'Set<String> (optional)',
    documentation: 'Static business resource tags (res:*) matched from the World Registry.',
  },
  {
    label: 'context.dbox.risk',
    insertText: 'context.dbox.risk',
    detail: 'Long',
    documentation: 'Effective delegation risk score evaluated for this principal.',
  },
  {
    label: 'context.dbox.transition.object_version',
    insertText: 'context.dbox.transition.object_version',
    detail: 'Long',
    documentation: 'Monotonic version number of the object undergoing taint:declassify or taint:endorse.',
  },
  {
    label: 'context.dbox.transition.from_conf',
    insertText: 'context.dbox.transition.from_conf',
    detail: 'Set<String>',
    documentation: 'Fine-grained confidentiality tags on the object before transition.',
  },
  {
    label: 'context.dbox.transition.to_conf',
    insertText: 'context.dbox.transition.to_conf',
    detail: 'Set<String>',
    documentation: 'Fine-grained confidentiality tags on the object after transition.',
  },
  {
    label: 'context.dbox.transition.removed_conf',
    insertText: 'context.dbox.transition.removed_conf',
    detail: 'Set<String>',
    documentation: 'Fine-grained confidentiality tags removed by this transition.',
  },
  {
    label: 'context.dbox.transition.from_conf_classes',
    insertText: 'context.dbox.transition.from_conf_classes',
    detail: 'Set<String>',
    documentation: 'Normalized confidentiality classes present on the object prior to transition.',
  },
  {
    label: 'context.dbox.transition.removed_conf_classes',
    insertText: 'context.dbox.transition.removed_conf_classes',
    detail: 'Set<String>',
    documentation: 'Normalized confidentiality classes removed by this transition.',
  },
  {
    label: 'context.dbox.transition.from_integ',
    insertText: 'context.dbox.transition.from_integ',
    detail: 'Set<String>',
    documentation: 'Integrity defect tags present on the object prior to transition.',
  },
  {
    label: 'context.dbox.transition.to_integ',
    insertText: 'context.dbox.transition.to_integ',
    detail: 'Set<String>',
    documentation: 'Integrity defect tags remaining on the object after transition.',
  },
  {
    label: 'context.dbox.transition.removed_integ',
    insertText: 'context.dbox.transition.removed_integ',
    detail: 'Set<String>',
    documentation: 'Integrity defect tags removed by taint:endorse.',
  },
  {
    label: 'context.dbox.transition.from_integ_classes',
    insertText: 'context.dbox.transition.from_integ_classes',
    detail: 'Set<String>',
    documentation: 'Normalized integrity defect classes present on the object prior to transition.',
  },
  {
    label: 'context.dbox.transition.removed_integ_classes',
    insertText: 'context.dbox.transition.removed_integ_classes',
    detail: 'Set<String>',
    documentation: 'Normalized integrity defect classes removed by taint:endorse.',
  },
  {
    label: 'Box::Action::"operation:review_status"',
    insertText: 'Box::Action::"operation:review_status"',
    detail: 'Action',
    documentation: 'Action authorizing outbox completion review status updates (PATCH /v1/operations/completions/{id}/status).',
  },
  {
    label: 'context.dbox.transition.provenance_clean',
    insertText: 'context.dbox.transition.provenance_clean',
    detail: 'Bool',
    documentation: 'Kernel-verified provenance invariant confirming the transition is free of untrusted tampering.',
  },
  {
    label: 'context.dbox.transition.approval_verified',
    insertText: 'context.dbox.transition.approval_verified',
    detail: 'Bool',
    documentation: 'True when accompanied by a kernel-verified single-use Release Approval.',
  },
  {
    label: 'context.dbox.transition.submitter',
    insertText: 'context.dbox.transition.submitter',
    detail: 'String',
    documentation: 'Authenticated principal submitting the declassify or endorse request.',
  },
  {
    label: 'context.dbox.transition.requester',
    insertText: 'context.dbox.transition.requester',
    detail: 'String',
    documentation: 'Agent principal requesting the release transition.',
  },
  {
    label: 'context.dbox.transition.approver',
    insertText: 'context.dbox.transition.approver',
    detail: 'String',
    documentation: 'Approving authority recorded for this transition.',
  },
  {
    label: 'context.dbox.delegation.origin',
    insertText: 'context.dbox.delegation.origin',
    detail: 'String',
    documentation: 'Root subject that originated the Delegation Permit chain.',
  },
  {
    label: 'context.dbox.delegation.chain',
    insertText: 'context.dbox.delegation.chain',
    detail: 'Set<String>',
    documentation: 'Principals along the active Delegation Permit hop chain.',
  },
  {
    label: 'context.dbox.delegation.hop_count',
    insertText: 'context.dbox.delegation.hop_count',
    detail: 'Long',
    documentation: 'Number of delegation hops in the active Delegation Permit.',
  },
  {
    label: 'context.dbox.delegation.scopes',
    insertText: 'context.dbox.delegation.scopes',
    detail: 'Set<String>',
    documentation: 'Intersected action scopes granted by the Delegation Permit.',
  },
  {
    label: 'context.dbox.delegation.task_id',
    insertText: 'context.dbox.delegation.task_id',
    detail: 'String',
    documentation: 'Task identifier scoping the active Delegation Permit lifecycle.',
  },
  {
    label: 'context.dbox.delegation.in_scope',
    insertText: 'context.dbox.delegation.in_scope',
    detail: 'Bool',
    documentation: 'Whether the current action satisfies the intersected Delegation Permit scopes.',
  },
  {
    label: 'context.dbox.delegation.clearance',
    insertText: 'context.dbox.delegation.clearance',
    detail: 'Set<String> (optional)',
    documentation: 'Explicit confidentiality or integrity clearance tags carried by the active Delegation Permit.',
  },
  {
    label: 'containsAll (positive sink clearance)',
    insertText:
      '["${1:secret:env}"].containsAll(context.dbox.payload_conf_classes) && context.dbox.payload_integ_classes.isEmpty()',
    detail: 'Snippet',
    documentation: 'Fail-closed positive set-inclusion clearance check for outbound sinks.',
    isSnippet: true,
  },
];

let registered = false;

export const DOGWOOD_MONARCH_BUILTINS: string[] = [
  'principal',
  'action',
  'resource',
  'context',
  'dbox',
  'input',
  'delegation',
  'transition',
  'direct_roles',
  'conf',
  'integ',
  'conf_classes',
  'integ_classes',
  'payload_conf',
  'payload_integ',
  'payload_conf_classes',
  'payload_integ_classes',
  'res_conf',
  'res_integ',
  'res_tags',
  'risk',
  'object_version',
  'from_conf',
  'to_conf',
  'removed_conf',
  'from_conf_classes',
  'removed_conf_classes',
  'from_integ',
  'to_integ',
  'removed_integ',
  'from_integ_classes',
  'removed_integ_classes',
  'operation:review_status',
  'provenance_clean',
  'approval_verified',
  'submitter',
  'requester',
  'approver',
  'origin',
  'chain',
  'hop_count',
  'scopes',
  'task_id',
  'in_scope',
  'clearance',
];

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
      'contains',
      'containsAll',
      'containsAny',
      'isEmpty',
    ],
    builtins: DOGWOOD_MONARCH_BUILTINS,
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

  monaco.languages.registerCompletionItemProvider(DOGWOOD_LANGUAGE_ID, {
    triggerCharacters: ['.'],
    provideCompletionItems: (model, position) => {
      const word = model.getWordUntilPosition(position);
      const linePrefix = model.getLineContent(position.lineNumber).slice(0, position.column - 1);
      const dboxMatch = linePrefix.match(/(context(?:\.dbox(?:\.(?:transition|delegation)?)?)?\.?[\w]*)$/);
      const startColumn = dboxMatch
        ? Math.max(1, position.column - dboxMatch[1].length)
        : word.startColumn;

      const range: Monaco.IRange = {
        startLineNumber: position.lineNumber,
        endLineNumber: position.lineNumber,
        startColumn,
        endColumn: position.column,
      };

      return {
        suggestions: DOGWOOD_COMPLETION_ITEMS.map((item) => ({
          label: item.label,
          kind: item.isSnippet
            ? monaco.languages.CompletionItemKind.Snippet
            : monaco.languages.CompletionItemKind.Property,
          insertText: item.insertText,
          insertTextRules: item.isSnippet
            ? monaco.languages.CompletionItemInsertTextRule.InsertAsSnippet
            : undefined,
          detail: item.detail,
          documentation: item.documentation,
          range,
        })),
      };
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
