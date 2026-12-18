import type { DocumentSpan, PolicyLayer, SourceSpan } from '../types/api';

export const POLICY_LAYER_ORDER: Record<PolicyLayer, number> = {
  global: 0,
  role: 1,
  workspace: 2,
  resource: 3,
};

export const POLICY_LAYER_LIST: PolicyLayer[] = ['global', 'role', 'workspace', 'resource'];

export const POLICY_LAYER_META: Record<
  PolicyLayer,
  {
    label: string;
    shortLabel: string;
    description: string;
    badgeClass: string;
    dotClass: string;
  }
> = {
  global: {
    label: 'Global 全局基线',
    shortLabel: 'Global',
    description: '强制全局安全基线（委托深度、白盒正向汇点控制、降密/背书不变量）',
    badgeClass: 'border-emerald-200 bg-emerald-50 text-emerald-800',
    dotClass: 'bg-emerald-500',
  },
  role: {
    label: 'Role 角色模板',
    shortLabel: 'Role',
    description: '按 Box::Role 实体层级或 direct_roles 绑定的复用角色权限模板',
    badgeClass: 'border-indigo-200 bg-indigo-50 text-indigo-800',
    dotClass: 'bg-indigo-500',
  },
  workspace: {
    label: 'Workspace 工作区',
    shortLabel: 'Workspace',
    description: '按 Box::Resource 工作区维度定制的隔离与授权策略',
    badgeClass: 'border-sky-200 bg-sky-50 text-sky-800',
    dotClass: 'bg-sky-500',
  },
  resource: {
    label: 'Resource 资源保护',
    shortLabel: 'Resource',
    description: '基于 context.dbox.res_tags 与 res_conf 的细粒度敏感资源防护',
    badgeClass: 'border-purple-200 bg-purple-50 text-purple-800',
    dotClass: 'bg-purple-500',
  },
};

export type RegistryTagNamespace = 'secret' | 'meta' | 'untrusted' | 'res' | 'unknown';

export const REGISTRY_TAG_NAMESPACE_META: Record<
  RegistryTagNamespace,
  { prefix: string; label: string; badgeClass: string }
> = {
  secret: {
    prefix: 'secret:',
    label: '内容机密性 (C)',
    badgeClass: 'border-purple-200 bg-purple-50 text-purple-800',
  },
  meta: {
    prefix: 'meta:',
    label: '元数据机密性 (C)',
    badgeClass: 'border-fuchsia-200 bg-fuchsia-50 text-fuchsia-800',
  },
  untrusted: {
    prefix: 'untrusted:',
    label: '完整性缺陷 (D)',
    badgeClass: 'border-amber-200 bg-amber-50 text-amber-800',
  },
  res: {
    prefix: 'res:',
    label: '静态资源标签',
    badgeClass: 'border-teal-200 bg-teal-50 text-teal-800',
  },
  unknown: {
    prefix: '',
    label: '未声明前缀',
    badgeClass: 'border-rose-300 bg-rose-50 text-rose-800',
  },
};

export function classifyRegistryTag(tag: string): RegistryTagNamespace {
  const trimmed = tag.trim();
  if (trimmed.startsWith('secret:') && trimmed.length > 'secret:'.length) return 'secret';
  if (trimmed.startsWith('meta:') && trimmed.length > 'meta:'.length) return 'meta';
  if (trimmed.startsWith('untrusted:') && trimmed.length > 'untrusted:'.length) return 'untrusted';
  if (trimmed.startsWith('res:') && trimmed.length > 'res:'.length) return 'res';
  return 'unknown';
}

export function isValidRegistryMatcherShorthand(matcher: string): boolean {
  const trimmed = matcher.trim();
  return /^(fs|net|http|mcp|channel):.+/.test(trimmed);
}

export interface AssemblablePolicyDoc {
  id: string;
  layer: PolicyLayer;
  priority: number;
  enabled: boolean;
  source: string;
  description?: string;
}

export interface AssembledSectionSpan {
  id: string;
  layer: PolicyLayer;
  priority: number;
  headerLine: number; // 1-based line number of delimiter comment
  contentStartLine: number; // 1-based first line of document source
  contentEndLine: number; // 1-based last line of document source
}

/** Exact ASCII / UTF-16 code-unit comparison matching Rust `String::cmp` on ASCII identifiers. */
export function compareAscii(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

export function comparePolicyDocuments(
  a: Pick<AssemblablePolicyDoc, 'id' | 'layer' | 'priority'>,
  b: Pick<AssemblablePolicyDoc, 'id' | 'layer' | 'priority'>,
): number {
  const layerDiff = (POLICY_LAYER_ORDER[a.layer] ?? 99) - (POLICY_LAYER_ORDER[b.layer] ?? 99);
  if (layerDiff !== 0) return layerDiff;
  if (a.priority !== b.priority) return a.priority - b.priority;
  return compareAscii(a.id, b.id);
}

export function sortPolicyDocuments<T extends Pick<AssemblablePolicyDoc, 'id' | 'layer' | 'priority'>>(
  docs: T[],
): T[] {
  return [...docs].sort(comparePolicyDocuments);
}

export function formatDocumentHeader(id: string, layer: PolicyLayer, priority: number): string {
  return `// === policy-document: ${id} (layer=${layer}, priority=${priority}) ===`;
}

const SECTION_HEADER_RE =
  /^\/\/ === policy-document: ([^\s(]+) \(layer=(global|role|workspace|resource), priority=(-?\d+)\) ===$/;

/**
 * Primary server-span mapper: converts a bundle-level SourceSpan into a document-local SourceSpan
 * using the authoritative `DocumentSpan` computed by `dbox-server`.
 */
export function mapBundleSpanUsingDocumentSpan(
  span: SourceSpan,
  docSpan: DocumentSpan,
  assembledSource?: string,
): SourceSpan | null {
  if (span.start_line < docSpan.start_line || span.start_line > docSpan.end_line) {
    return null;
  }
  let contentStartLine = docSpan.start_line;
  if (assembledSource) {
    const lines = assembledSource.split('\n');
    const firstLine = lines[docSpan.start_line - 1] ?? '';
    if (SECTION_HEADER_RE.test(firstLine)) {
      contentStartLine = docSpan.start_line + 1;
    }
  } else if (docSpan.id !== 'default') {
    contentStartLine = docSpan.start_line + 1;
  }
  if (span.start_line < contentStartLine) {
    return null;
  }
  const offset = contentStartLine - 1;
  return {
    ...span,
    start_line: Math.max(1, span.start_line - offset),
    end_line: Math.max(1, Math.min(docSpan.end_line, span.end_line) - offset),
  };
}

/**
 * Mirrors Rust `dbox-server::layered::assemble_policy_documents_with_spans` byte-for-byte.
 * Used by MockGrimselBackend and as an offline preview fallback when server spans are unavailable.
 */
export function assemblePolicyDocuments(docs: AssemblablePolicyDoc[]): {
  source: string;
  sections: AssembledSectionSpan[];
  documentSpans: DocumentSpan[];
} {
  const enabledDocs = sortPolicyDocuments(docs.filter((d) => d.enabled));
  if (enabledDocs.length === 0) {
    return { source: '', sections: [], documentSpans: [] };
  }

  let out = '';
  const sections: AssembledSectionSpan[] = [];
  const documentSpans: DocumentSpan[] = [];

  for (let idx = 0; idx < enabledDocs.length; idx += 1) {
    const doc = enabledDocs[idx];
    if (idx > 0) {
      if (!out.endsWith('\n')) {
        out += '\n';
      }
      out += '\n';
    }
    const headerLine = out.split('\n').length;
    const header = formatDocumentHeader(doc.id, doc.layer, doc.priority);
    out += `${header}\n`;
    const contentStartLine = headerLine + 1;
    out += doc.source;

    const lineCount =
      doc.source.length === 0
        ? 0
        : doc.source.endsWith('\n')
          ? doc.source.slice(0, -1).split('\n').length
          : doc.source.split('\n').length;
    const contentEndLine = lineCount === 0 ? contentStartLine : contentStartLine + lineCount - 1;
    const spanEndLine = lineCount === 0 ? headerLine : contentEndLine;

    sections.push({
      id: doc.id,
      layer: doc.layer,
      priority: doc.priority,
      headerLine,
      contentStartLine,
      contentEndLine,
    });
    documentSpans.push({
      id: doc.id,
      name: doc.description?.trim() ? doc.description.trim() : doc.id,
      start_line: headerLine,
      end_line: spanEndLine,
    });
  }

  return { source: out, sections, documentSpans };
}

/**
 * Parses an assembled multi-document bundle back into its constituent sections.
 * Fallback helper only; primary flow consumes server-computed `assembled_source` and `document_spans`.
 */
export function parseAssembledBundle(bundleSource: string): AssemblablePolicyDoc[] | null {
  const lines = bundleSource.split('\n');
  const docs: AssemblablePolicyDoc[] = [];
  let current: { id: string; layer: PolicyLayer; priority: number; lines: string[] } | null = null;

  for (const line of lines) {
    const m = line.match(SECTION_HEADER_RE);
    if (m) {
      if (current) {
        const bodyLines = [...current.lines];
        if (bodyLines.length > 0 && bodyLines[bodyLines.length - 1] === '') {
          bodyLines.pop();
        }
        docs.push({
          id: current.id,
          layer: current.layer,
          priority: current.priority,
          enabled: true,
          source: bodyLines.length > 0 ? `${bodyLines.join('\n')}\n` : '',
        });
      }
      current = {
        id: m[1],
        layer: m[2] as PolicyLayer,
        priority: Number(m[3]),
        lines: [],
      };
    } else if (current) {
      current.lines.push(line);
    }
  }

  if (current) {
    docs.push({
      id: current.id,
      layer: current.layer,
      priority: current.priority,
      enabled: true,
      source: current.lines.join('\n'),
    });
  }

  return docs.length > 0 ? docs : null;
}

/**
 * Offline fallback preview builder when server candidate assembly is not yet fetched.
 * Primary path in PolicyWorkbench consumes server `assembled_source` and `document_spans`.
 */
export function buildCandidateBundleWithDoc(
  liveBundleSource: string,
  editedDoc: AssemblablePolicyDoc,
): { source: string; sections: AssembledSectionSpan[]; documentSpans: DocumentSpan[] } {
  const parsed = parseAssembledBundle(liveBundleSource);
  if (!parsed) {
    if (!editedDoc.enabled) return { source: '', sections: [], documentSpans: [] };
    return assemblePolicyDocuments([editedDoc]);
  }
  const filtered = parsed.filter((d) => d.id !== editedDoc.id);
  if (editedDoc.enabled) {
    filtered.push(editedDoc);
  }
  return assemblePolicyDocuments(filtered);
}

/** Maps a compiled-bundle SourceSpan into a document-local SourceSpan using offline section metadata. */
export function mapBundleSpanToDocSpan(
  span: SourceSpan,
  section: AssembledSectionSpan,
): SourceSpan | null {
  if (span.start_line < section.contentStartLine || span.start_line > section.contentEndLine) {
    return null;
  }
  const offset = section.contentStartLine - 1;
  return {
    ...span,
    start_line: Math.max(1, span.start_line - offset),
    end_line: Math.max(1, Math.min(section.contentEndLine, span.end_line) - offset),
  };
}

export function isValidPolicyDocumentId(id: string): boolean {
  if (!id || id.length > 128 || id === '.' || id === '..' || id.toLowerCase() === 'validate') {
    return false;
  }
  return /^[a-zA-Z0-9._-]+$/.test(id);
}

export function isValidRoleId(id: string): boolean {
  if (!id || id.length > 128 || id === '.' || id === '..') return false;
  return /^[a-zA-Z0-9._:-]+$/.test(id);
}

export function isValidResourceGroupId(id: string): boolean {
  if (!id || id.length > 128 || id === '.' || id === '..') return false;
  return /^[a-zA-Z0-9._-]+$/.test(id);
}

export function getStarterPolicyTemplate(layer: PolicyLayer, docId: string): string {
  const safeRuleId = docId.replace(/[^a-zA-Z0-9_]/g, '_').replace(/^_+/, '') || 'custom_rule';
  switch (layer) {
    case 'global':
      return `// Global baseline policy: ${docId}\n\n@id("${safeRuleId}_guard")\n@description("Global guardrail rule")\nforbid (principal, action == Box::Action::"shell:spawn", resource)\nwhen {\n    context has dbox &&\n    context.dbox.risk >= 2\n};\n`;
    case 'role':
      return `// Role template policy: ${docId}\n\n@id("${safeRuleId}_permit")\n@description("Allow role-scoped file read in workspace")\npermit (\n    principal in Box::Role::"coder",\n    action == Box::Action::"fs:read",\n    resource\n)\nwhen {\n    context.input.path like "~/proj/*"\n};\n`;
    case 'workspace':
      return `// Workspace policy: ${docId}\n\n@id("${safeRuleId}_ws_guard")\n@description("Workspace scoped protection rule")\nforbid (\n    principal,\n    action == Box::Action::"fs:delete",\n    resource == Box::Resource::"pay-service"\n)\nwhen {\n    context has dbox &&\n    context.dbox.risk >= 1\n};\n`;
    case 'resource':
      return `// Resource protection policy: ${docId}\n\n@id("${safeRuleId}_res_guard")\n@description("Block destructive access to tagged sensitive resources")\nforbid (\n    principal,\n    action in [Box::Action::"fs:write", Box::Action::"fs:delete"],\n    resource\n)\nwhen {\n    context has dbox &&\n    context.dbox has res_tags &&\n    context.dbox.res_tags.contains("res:migrations")\n};\n`;
  }
}
