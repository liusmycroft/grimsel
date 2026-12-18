import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  BookOpen,
  CheckCircle2,
  Eye,
  FileCode2,
  GitCompare,
  History,
  Layers,
  Play,
  Plus,
  RotateCcw,
  ShieldCheck,
  Trash2,
  UploadCloud,
} from 'lucide-react';
import type { GrimselApiClient } from '../../lib/apiClient';
import {
  aggregateEnvOutcomesVerdict,
  formatNsTime,
  hashText,
  shortHash,
} from '../../lib/format';
import {
  POLICY_LAYER_LIST,
  POLICY_LAYER_META,
  getStarterPolicyTemplate,
  isValidPolicyDocumentId,
  mapBundleSpanUsingDocumentSpan,
  sortPolicyDocuments,
} from '../../lib/policyAssembly';
import {
  GrimselApiError,
  type AnalyzerJobStatus,
  type ComparisonReport,
  type DefectFinding,
  type DocumentSpan,
  type ExplainRuleItem,
  type GetPoliciesResponse,
  type PerimeterReport,
  type PolicyDocumentDetail,
  type PolicyDocumentSummary,
  type PolicyHistoryDetail,
  type PolicyHistorySummary,
  type PolicyLayer,
  type PolicyValidateResponse,
  type SourceSpan,
  type ValidateReport,
} from '../../types/api';
import { DogwoodCodeEditor, DogwoodDiffEditor, type JumpSpanTarget } from '../common/CodeEditor';
import { Drawer, Modal } from '../common/Drawer';
import { DecisionBadge, GreenlightBadge, SeverityBadge } from '../common/StatusBadge';

export interface BoundStaticAnalysis {
  policyHash: string;
  /** Candidate bundle digest computed by dry-run assembly (distinct from analyzer-verified live model_hash). */
  candidateModelHash?: string;
  /** Live bundle model_hash verified by grimsel-analyzer-service across all submitted jobs. */
  verifiedModelHash?: string | null;
  /** Backwards-compatible digest field associated with this analysis run. */
  modelHash?: string;
  /** Whether the verified source matched the live assembled server bundle at submission time. */
  analyzedLiveBundle?: boolean;
  /** Perimeter preset evaluated alongside validate and compare, or null when skipped. */
  perimeterPreset?: string | null;
  validateJob?: AnalyzerJobStatus<ValidateReport>;
  comparisonJob?: AnalyzerJobStatus<ComparisonReport>;
  perimeterJob?: AnalyzerJobStatus<PerimeterReport> | null;
  findings: DefectFinding[];
  comparison: ComparisonReport | null;
  perimeter?: PerimeterReport | null;
  warnings?: string[];
}

export type PolicyVerificationState =
  | 'unverified'
  | 'verifying'
  | 'verified'
  | 'stale_or_failed';

const DEFAULT_WORKBENCH_PERIMETER_PRESET = 'grimsel-standard';

function collectUniqueWarnings(...lists: Array<readonly string[] | null | undefined>): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const list of lists) {
    if (!list) continue;
    for (const raw of list) {
      const trimmed = typeof raw === 'string' ? raw.trim() : '';
      if (trimmed && !seen.has(trimmed)) {
        seen.add(trimmed);
        out.push(trimmed);
      }
    }
  }
  return out;
}

function normalizeOptionalHash(raw: string | null | undefined): string | null {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  return trimmed.length > 0 ? trimmed : null;
}

function isComparisonReportAccepted(
  job: AnalyzerJobStatus<ComparisonReport> | undefined,
  report: ComparisonReport | null,
): boolean {
  if (!report) return false;
  if (job && job.status !== 'succeeded') return false;
  if (job && job.gate_passed === false) return false;
  if (report.inconclusive || report.passed !== true) return false;

  const rawVerdict = typeof report.verdict === 'string' ? report.verdict.trim() : '';
  if (rawVerdict) {
    const allowedVerdicts = new Set(['no_new_access', 'verified', 'verified-assuming']);
    if (!allowedVerdicts.has(rawVerdict)) {
      return false;
    }
  }

  if (Array.isArray(report.env_outcomes) && report.env_outcomes.length > 0) {
    const aggregated = aggregateEnvOutcomesVerdict(report.env_outcomes);
    if (
      aggregated === 'not-verified' ||
      aggregated === 'inconclusive' ||
      aggregated === 'verified-not-replayed'
    ) {
      return false;
    }
  }

  return true;
}

export interface WorkbenchVerificationEvaluation {
  validatePassed: boolean;
  comparisonPassed: boolean;
  perimeterRequired: boolean;
  perimeterPassed: boolean;
  identityVerified: boolean;
  identityReason: string | null;
  verifiedModelHash: string | null;
  candidateDigest: string;
  warnings: string[];
  blockingFindings: DefectFinding[];
  allGatesPassed: boolean;
}

export function evaluateBoundStaticAnalysis(
  analysis: BoundStaticAnalysis,
  expectedLiveModelHash: string,
): WorkbenchVerificationEvaluation {
  const validateJob = analysis.validateJob;
  const comparisonJob = analysis.comparisonJob;
  const perimeterJob = analysis.perimeterJob ?? null;
  const validateReport = validateJob?.result ?? null;
  const comparisonReport = analysis.comparison ?? comparisonJob?.result ?? null;
  const perimeterReport = analysis.perimeter ?? perimeterJob?.result ?? null;
  const findings = analysis.findings ?? validateReport?.findings ?? [];

  const blockingFindings = findings.filter(
    (f) => f.severity === 'high' || f.severity === 'medium',
  );
  const validatePassed = Boolean(
    validateJob &&
      validateJob.status === 'succeeded' &&
      validateJob.gate_passed !== false &&
      validateReport?.clean === true &&
      blockingFindings.length === 0,
  );

  const comparisonPassed = isComparisonReportAccepted(comparisonJob, comparisonReport);

  const perimeterRequired = Boolean(analysis.perimeterPreset && analysis.perimeterPreset.trim());
  const perimeterPassed = !perimeterRequired
    ? true
    : Boolean(
        perimeterJob &&
          perimeterJob.status === 'succeeded' &&
          perimeterJob.gate_passed === true &&
          perimeterReport?.clean === true &&
          (perimeterReport?.violations?.length ?? 0) === 0,
      );

  const warnings = collectUniqueWarnings(
    analysis.warnings,
    validateJob?.warnings,
    validateReport?.warnings,
    comparisonJob?.warnings,
    perimeterJob?.warnings,
    perimeterReport?.warnings,
  );

  const submittedJobs: Array<{ label: string; job: AnalyzerJobStatus | undefined | null }> = [
    { label: 'validate', job: validateJob },
    { label: 'check_no_new_access', job: comparisonJob },
    ...(perimeterRequired ? [{ label: 'perimeter', job: perimeterJob }] : []),
  ];

  const expectedLive = normalizeOptionalHash(expectedLiveModelHash);
  const candidateHash = normalizeOptionalHash(analysis.candidateModelHash);
  const analyzedLive = Boolean(analysis.analyzedLiveBundle);
  const returnedHashes = submittedJobs.map((entry) => ({
    label: entry.label,
    hash: normalizeOptionalHash(entry.job?.model_hash),
  }));

  let identityVerified = true;
  let identityReason: string | null = null;
  let verifiedModelHash: string | null = null;

  if (analyzedLive) {
    if (expectedLive) {
      const missing = returnedHashes.filter((r) => !r.hash).map((r) => r.label);
      const mismatched = returnedHashes
        .filter((r) => r.hash && r.hash !== expectedLive)
        .map((r) => `${r.label}=${shortHash(r.hash!)}`);
      if (missing.length > 0) {
        identityVerified = false;
        identityReason = `分析任务未返回已验证的线上 model_hash（缺失：${missing.join(', ')}）`;
      } else if (mismatched.length > 0) {
        identityVerified = false;
        identityReason = `分析任务返回的 model_hash 与当前线上模型 ${shortHash(expectedLive)} 不一致（${mismatched.join(', ')}）`;
      } else {
        verifiedModelHash = expectedLive;
      }
    } else {
      const present = Array.from(
        new Set(returnedHashes.map((r) => r.hash).filter((h): h is string => Boolean(h))),
      );
      if (present.length > 1) {
        identityVerified = false;
        identityReason = '各分析任务返回的 model_hash 互相不一致';
      } else {
        verifiedModelHash = present[0] ?? null;
      }
    }
  } else {
    const present = Array.from(
      new Set(returnedHashes.map((r) => r.hash).filter((h): h is string => Boolean(h))),
    );
    if (present.length > 1) {
      identityVerified = false;
      identityReason = '候选草稿各分析任务返回的模型标识互相不一致';
    } else if (present.length === 1) {
      const returned = present[0];
      if (candidateHash && returned !== candidateHash) {
        identityVerified = false;
        identityReason = `分析任务返回的 model_hash (${shortHash(returned)}) 与候选草稿摘要 (${shortHash(candidateHash)}) 不一致`;
      } else if (!candidateHash && expectedLive && returned === expectedLive) {
        identityVerified = false;
        identityReason = `分析任务返回了旧线上 model_hash (${shortHash(returned)})，与当前已修改草稿不匹配`;
      }
    }
    verifiedModelHash = null;
  }

  const candidateDigest = candidateHash || analysis.policyHash;
  const allGatesPassed =
    validatePassed &&
    comparisonPassed &&
    perimeterPassed &&
    warnings.length === 0 &&
    identityVerified;

  return {
    validatePassed,
    comparisonPassed,
    perimeterRequired,
    perimeterPassed,
    identityVerified,
    identityReason,
    verifiedModelHash,
    candidateDigest,
    warnings,
    blockingFindings,
    allGatesPassed,
  };
}

function parseCsvTags(raw: string): string[] {
  return Array.from(
    new Set(
      raw
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean),
    ),
  );
}

export function PolicyWorkbench({
  client,
  livePolicy,
  draftSource,
  onDraftChange,
  onPolicyUpdated,
  boundAnalysis,
  onAnalysisComplete,
  jumpTarget,
  spanDriftWarning,
  onClearSpanDriftWarning,
  onJumpToSpan,
  onOpenPanel2WithDraft,
}: {
  client: GrimselApiClient;
  livePolicy: GetPoliciesResponse | null;
  draftSource: string;
  onDraftChange: (next: string) => void;
  onPolicyUpdated: () => Promise<void>;
  boundAnalysis: BoundStaticAnalysis | null;
  onAnalysisComplete: (analysis: BoundStaticAnalysis) => void;
  jumpTarget: JumpSpanTarget | null;
  spanDriftWarning?: string | null;
  onClearSpanDriftWarning?: () => void;
  onJumpToSpan: (span: SourceSpan) => void;
  onOpenPanel2WithDraft: () => void;
}) {
  const [checkingStatic, setCheckingStatic] = useState(false);
  const [handoffPending, setHandoffPending] = useState(false);
  const [staticError, setStaticError] = useState<string | null>(null);
  const [perimeterPreset, setPerimeterPreset] = useState<string>(DEFAULT_WORKBENCH_PERIMETER_PRESET);
  const activeCheckAbortRef = useRef<AbortController | null>(null);

  // Multi-document layered policy state (auto-falls back to legacy single-doc on HTTP 404)
  const [multiDocMode, setMultiDocMode] = useState<'loading' | 'enabled' | 'legacy'>('loading');
  const [docList, setDocList] = useState<PolicyDocumentSummary[]>([]);
  const [docListGeneration, setDocListGeneration] = useState<number | null>(null);
  const [serverAssembledSource, setServerAssembledSource] = useState<string>('');
  const [serverDocumentSpans, setServerDocumentSpans] = useState<DocumentSpan[]>([]);
  const [serverModelHash, setServerModelHash] = useState<string>('');
  const [candidateAssembled, setCandidateAssembled] = useState<{
    assembledSource: string;
    documentSpans: DocumentSpan[];
    modelHash: string;
  } | null>(null);
  const [publishWarnings, setPublishWarnings] = useState<string[]>([]);
  const [selectedView, setSelectedView] = useState<'compiled' | 'doc'>('doc');
  const [selectedDocId, setSelectedDocId] = useState<string | null>(null);
  const [selectedDocDetail, setSelectedDocDetail] = useState<PolicyDocumentDetail | null>(null);
  const [loadingDoc, setLoadingDoc] = useState(false);
  const [togglingDocId, setTogglingDocId] = useState<string | null>(null);

  // Editable draft state for selected individual document
  const [docDraftSource, setDocDraftSource] = useState('');
  const [docDraftLayer, setDocDraftLayer] = useState<PolicyLayer>('global');
  const [docDraftPriority, setDocDraftPriority] = useState<number>(0);
  const [docDraftDescription, setDocDraftDescription] = useState('');
  const [docDraftEnabled, setDocDraftEnabled] = useState(true);
  const [docDraftRolesText, setDocDraftRolesText] = useState('');
  const [docDraftWorkspacesText, setDocDraftWorkspacesText] = useState('');
  const [docDraftResourceTagsText, setDocDraftResourceTagsText] = useState('');

  // Track unsaved local doc edits to avoid clobbering during background polls
  const docDirtyRef = useRef(false);
  const lastJumpSeqRef = useRef<number>(0);

  // Create Policy Document modal
  const [createOpen, setCreateOpen] = useState(false);
  const [createId, setCreateId] = useState('');
  const [createLayer, setCreateLayer] = useState<PolicyLayer>('role');
  const [createPriority, setCreatePriority] = useState('10');
  const [createDescription, setCreateDescription] = useState('');
  const [createEnabled, setCreateEnabled] = useState(true);
  const [createUseStarter, setCreateUseStarter] = useState(true);
  const [createCustomSource, setCreateCustomSource] = useState('');
  const [createRolesText, setCreateRolesText] = useState('');
  const [createWorkspacesText, setCreateWorkspacesText] = useState('');
  const [createResTagsText, setCreateResTagsText] = useState('');
  const [createError, setCreateError] = useState<string | null>(null);
  const [creatingDoc, setCreatingDoc] = useState(false);

  // Delete Policy Document modal
  const [deleteTargetDoc, setDeleteTargetDoc] = useState<PolicyDocumentSummary | null>(null);
  const [deleteComment, setDeleteComment] = useState('');
  const [deletingDoc, setDeletingDoc] = useState(false);

  // Unsaved-edits confirmation before switching documents
  const [pendingSwitchDocId, setPendingSwitchDocId] = useState<string | null>(null);

  // Dry-run replay diff
  const [dryRunResult, setDryRunResult] = useState<PolicyValidateResponse | null>(null);
  const [runningDryRun, setRunningDryRun] = useState(false);

  // Explain drawer
  const [explainOpen, setExplainOpen] = useState(false);
  const [explainRules, setExplainRules] = useState<ExplainRuleItem[]>([]);
  const [explaining, setExplaining] = useState(false);

  // Publish modal & 409 conflict
  const [publishOpen, setPublishOpen] = useState(false);
  const [publishAuthor, setPublishAuthor] = useState('sec-admin@grimsel');
  const [publishComment, setPublishComment] = useState('');
  const [forceConfirmText, setForceConfirmText] = useState('');
  const [publishing, setPublishing] = useState(false);
  const [publishStatus, setPublishStatus] = useState<{ kind: 'ok' | 'err'; msg: string } | null>(
    null,
  );
  const [conflictDiffSource, setConflictDiffSource] = useState<{
    serverGen: number;
    serverSource: string;
    docId?: string;
  } | null>(null);

  // History & Rollback drawer
  const [historyOpen, setHistoryOpen] = useState(false);
  const [historyList, setHistoryList] = useState<PolicyHistorySummary[]>([]);
  const [leftGen, setLeftGen] = useState<number | null>(null);
  const [rightGen, setRightGen] = useState<number | null>(null);
  const [leftDetail, setLeftDetail] = useState<PolicyHistoryDetail | null>(null);
  const [rightDetail, setRightDetail] = useState<PolicyHistoryDetail | null>(null);
  const [rollingBack, setRollingBack] = useState(false);

  useEffect(() => {
    return () => {
      activeCheckAbortRef.current?.abort();
    };
  }, []);

  const hydrateDocDraft = useCallback((detail: PolicyDocumentDetail) => {
    setSelectedDocDetail(detail);
    setDocDraftSource(detail.source);
    setDocDraftLayer(detail.layer);
    setDocDraftPriority(detail.priority);
    setDocDraftDescription(detail.description || '');
    setDocDraftEnabled(detail.enabled);
    setDocDraftRolesText((detail.bindings?.roles || []).join(', '));
    setDocDraftWorkspacesText((detail.bindings?.workspaces || []).join(', '));
    setDocDraftResourceTagsText((detail.bindings?.resource_tags || []).join(', '));
  }, []);

  const loadDocumentDetail = useCallback(
    async (docId: string, preserveIfDirty = false) => {
      setLoadingDoc(true);
      try {
        const detail = await client.getPolicyDocument(docId);
        if (preserveIfDirty && docDirtyRef.current) {
          setSelectedDocDetail(detail);
        } else {
          hydrateDocDraft(detail);
        }
      } catch (err) {
        setPublishStatus({
          kind: 'err',
          msg: `加载策略文档 "${docId}" 失败：${err instanceof Error ? err.message : String(err)}`,
        });
      } finally {
        setLoadingDoc(false);
      }
    },
    [client, hydrateDocDraft],
  );

  const loadDocuments = useCallback(
    async (preferredDocId?: string | null) => {
      try {
        const res = await client.listPolicyDocuments();
        const sorted = sortPolicyDocuments(res.documents);
        setMultiDocMode('enabled');
        setDocList(sorted);
        setDocListGeneration(res.generation);
        setServerAssembledSource(res.assembled_source || livePolicy?.assembled_source || livePolicy?.source || '');
        setServerDocumentSpans(res.document_spans ?? livePolicy?.document_spans ?? []);
        setServerModelHash(res.model_hash || livePolicy?.model_hash || '');
        setCandidateAssembled(null);

        if (sorted.length === 0) {
          setSelectedDocId(null);
          setSelectedDocDetail(null);
          setSelectedView('compiled');
          return;
        }

        const candidateId =
          preferredDocId && sorted.some((d) => d.id === preferredDocId)
            ? preferredDocId
            : selectedDocId && sorted.some((d) => d.id === selectedDocId)
              ? selectedDocId
              : (sorted.find((d) => d.enabled)?.id ?? sorted[0].id);

        const switchedDoc = candidateId !== selectedDocId;
        setSelectedDocId(candidateId);
        await loadDocumentDetail(candidateId, !switchedDoc && preferredDocId === undefined);
      } catch (err) {
        if (
          err instanceof GrimselApiError &&
          (err.status === 404 || err.status === 405 || err.status === 501)
        ) {
          setMultiDocMode('legacy');
          setDocList([]);
          setSelectedDocId(null);
          setSelectedDocDetail(null);
        } else {
          setMultiDocMode((prev) => (prev === 'loading' ? 'legacy' : prev));
        }
      }
    },
    [client, loadDocumentDetail, selectedDocId],
  );

  useEffect(() => {
    void loadDocuments();
  }, [client, livePolicy?.generation]); // eslint-disable-line react-hooks/exhaustive-deps

  // Automatically switch to Compiled Bundle view when jumping to a Panel 2 source span
  useEffect(() => {
    if (multiDocMode === 'loading') return;
    if (jumpTarget && jumpTarget.seq !== lastJumpSeqRef.current) {
      lastJumpSeqRef.current = jumpTarget.seq;
      if (multiDocMode === 'enabled') {
        setSelectedView('compiled');
      }
    }
  }, [jumpTarget, multiDocMode]);

  const isDocEditing = multiDocMode === 'enabled' && selectedView === 'doc' && Boolean(selectedDocId);
  const isCompiledReadOnly = multiDocMode === 'enabled' && selectedView === 'compiled';

  // Per-document dirty state stays independent of Document vs Compiled Bundle view
  // so toggling to Compiled Bundle and returning never drops unsaved edits.
  const isSelectedDocDirty = useMemo(() => {
    if (multiDocMode !== 'enabled' || !selectedDocId || !selectedDocDetail) return false;
    const rolesNow = parseCsvTags(docDraftRolesText).join(',');
    const rolesOrig = (selectedDocDetail.bindings?.roles || []).join(',');
    const wsNow = parseCsvTags(docDraftWorkspacesText).join(',');
    const wsOrig = (selectedDocDetail.bindings?.workspaces || []).join(',');
    const tagsNow = parseCsvTags(docDraftResourceTagsText).join(',');
    const tagsOrig = (selectedDocDetail.bindings?.resource_tags || []).join(',');
    return (
      docDraftSource !== selectedDocDetail.source ||
      docDraftLayer !== selectedDocDetail.layer ||
      docDraftPriority !== selectedDocDetail.priority ||
      docDraftDescription !== (selectedDocDetail.description || '') ||
      docDraftEnabled !== selectedDocDetail.enabled ||
      rolesNow !== rolesOrig ||
      wsNow !== wsOrig ||
      tagsNow !== tagsOrig
    );
  }, [
    multiDocMode,
    selectedDocId,
    selectedDocDetail,
    docDraftSource,
    docDraftLayer,
    docDraftPriority,
    docDraftDescription,
    docDraftEnabled,
    docDraftRolesText,
    docDraftWorkspacesText,
    docDraftResourceTagsText,
  ]);

  useEffect(() => {
    docDirtyRef.current = isSelectedDocDirty;
  }, [isSelectedDocDirty]);

  const handleDocSourceChange = (nextSource: string) => {
    setDocDraftSource(nextSource);
    setCandidateAssembled(null);
  };

  const handleDocLayerChange = (nextLayer: PolicyLayer) => {
    setDocDraftLayer(nextLayer);
    setCandidateAssembled(null);
  };

  const handleDocPriorityChange = (nextPriority: number) => {
    const safePriority = Number.isFinite(nextPriority) ? nextPriority : 0;
    setDocDraftPriority(safePriority);
    setCandidateAssembled(null);
  };

  const performSelectDocument = async (docId: string) => {
    setSelectedView('doc');
    setSelectedDocId(docId);
    setDryRunResult(null);
    setConflictDiffSource(null);
    setCandidateAssembled(null);
    setStaticError(null);
    const liveBundle = serverAssembledSource || livePolicy?.assembled_source || livePolicy?.source;
    if (liveBundle) {
      onDraftChange(liveBundle);
    }
    docDirtyRef.current = false;
    await loadDocumentDetail(docId, false);
  };

  const handleSelectDocument = async (docId: string) => {
    if (docId === selectedDocId) {
      if (selectedView === 'doc') return;
      // Returning from Compiled Bundle view to the active document keeps unsaved edits intact.
      setSelectedView('doc');
      setConflictDiffSource(null);
      if (!selectedDocDetail) {
        await loadDocumentDetail(docId, true);
      }
      return;
    }
    if (isSelectedDocDirty) {
      setPendingSwitchDocId(docId);
      return;
    }
    await performSelectDocument(docId);
  };

  const handleSelectCompiledBundle = () => {
    setSelectedView('compiled');
    setConflictDiffSource(null);
  };

  const effectiveGeneration = docListGeneration ?? livePolicy?.generation;
  const liveModelHash = serverModelHash || livePolicy?.model_hash || '';
  const effectiveModelHash = candidateAssembled?.modelHash || liveModelHash;
  const activeDocumentSpans = useMemo(
    () =>
      candidateAssembled?.documentSpans && candidateAssembled.documentSpans.length > 0
        ? candidateAssembled.documentSpans
        : serverDocumentSpans.length > 0
          ? serverDocumentSpans
          : (livePolicy?.document_spans ?? []),
    [candidateAssembled?.documentSpans, livePolicy?.document_spans, serverDocumentSpans],
  );
  const compiledDisplaySource =
    candidateAssembled?.assembledSource ||
    serverAssembledSource ||
    livePolicy?.assembled_source ||
    draftSource;

  const hasUnassembledDocEdits =
    multiDocMode === 'enabled' && Boolean(selectedDocId) && isSelectedDocDirty && !candidateAssembled;
  const currentDraftHash = hashText(
    multiDocMode === 'enabled' ? compiledDisplaySource : draftSource,
  );
  const analysisModelMatches =
    !boundAnalysis?.analyzedLiveBundle ||
    !liveModelHash ||
    !boundAnalysis.verifiedModelHash ||
    boundAnalysis.verifiedModelHash === liveModelHash;
  const analysisPresetMatches =
    !boundAnalysis ||
    (boundAnalysis.perimeterPreset ?? null) === (perimeterPreset.trim() || null);
  const analysisFresh = Boolean(
    !hasUnassembledDocEdits &&
      boundAnalysis &&
      boundAnalysis.policyHash === currentDraftHash &&
      analysisModelMatches &&
      analysisPresetMatches,
  );
  const analysisStale = Boolean(boundAnalysis && !analysisFresh);

  const verificationEval = useMemo(
    () => (boundAnalysis ? evaluateBoundStaticAnalysis(boundAnalysis, liveModelHash) : null),
    [boundAnalysis, liveModelHash],
  );

  const activeFindings = analysisFresh && boundAnalysis ? boundAnalysis.findings : [];
  const comparisonReport = analysisFresh && boundAnalysis ? boundAnalysis.comparison : null;
  const perimeterReport = analysisFresh && boundAnalysis ? (boundAnalysis.perimeter ?? null) : null;
  const analysisWarnings = analysisFresh && verificationEval ? verificationEval.warnings : [];

  // Map bundle-level findings to document-local line numbers strictly using authoritative server document_spans.
  const editorFindings = useMemo(() => {
    if (!isDocEditing || !selectedDocId) return activeFindings;
    const serverSpan = activeDocumentSpans.find((s) => s.id === selectedDocId);
    if (!serverSpan || hasUnassembledDocEdits) {
      return [];
    }
    const mapped: DefectFinding[] = [];
    for (const f of activeFindings) {
      if (!f.span) continue;
      const localSpan = mapBundleSpanUsingDocumentSpan(f.span, serverSpan, compiledDisplaySource);
      if (localSpan) {
        mapped.push({ ...f, span: localSpan });
      }
    }
    return mapped;
  }, [
    activeDocumentSpans,
    activeFindings,
    compiledDisplaySource,
    hasUnassembledDocEdits,
    isDocEditing,
    selectedDocId,
  ]);

  const aggregatedVerdict = comparisonReport
    ? aggregateEnvOutcomesVerdict(
        comparisonReport.env_outcomes,
        comparisonReport.verdict === 'verified' ||
          comparisonReport.verdict === 'verified-assuming' ||
          comparisonReport.verdict === 'holds-only-for-these-spellings' ||
          comparisonReport.verdict === 'verified-not-replayed' ||
          comparisonReport.verdict === 'inconclusive' ||
          comparisonReport.verdict === 'not-verified'
          ? comparisonReport.verdict
          : undefined,
      )
    : null;

  const blockingFindings =
    analysisFresh && verificationEval ? verificationEval.blockingFindings : [];
  const validateFailed = Boolean(analysisFresh && verificationEval && !verificationEval.validatePassed);
  const comparisonFailed = Boolean(
    analysisFresh && verificationEval && !verificationEval.comparisonPassed,
  );
  const perimeterFailed = Boolean(
    analysisFresh &&
      verificationEval &&
      verificationEval.perimeterRequired &&
      !verificationEval.perimeterPassed,
  );
  const identityFailed = Boolean(
    analysisFresh && verificationEval && !verificationEval.identityVerified,
  );
  const hasAnalysisWarnings = analysisWarnings.length > 0;
  const requiresStrongConfirm =
    blockingFindings.length > 0 || validateFailed || comparisonFailed || perimeterFailed;

  // Explicit 4-state verification status (unverified / verifying / verified / stale_or_failed)
  const verificationState: PolicyVerificationState = checkingStatic
    ? 'verifying'
    : staticError
      ? 'stale_or_failed'
      : !boundAnalysis
        ? 'unverified'
        : analysisFresh && verificationEval?.allGatesPassed
          ? 'verified'
          : 'stale_or_failed';

  const verifiedIdentityLabel = verificationEval?.verifiedModelHash
    ? `已验证线上 model_hash ${shortHash(verificationEval.verifiedModelHash)}`
    : `候选草稿 ${shortHash(verificationEval?.candidateDigest || currentDraftHash)} · 未发布`;

  const failureReasons: string[] = [];
  if (validateFailed) {
    failureReasons.push(
      blockingFindings.length > 0
        ? `存在 ${blockingFindings.length} 条 Medium/High 阻断性静态缺陷 (validate.clean=false)`
        : '静态校验未通过 (validate.clean=false)',
    );
  }
  if (comparisonFailed) {
    failureReasons.push('无扩权门禁未通过或存在未决/反例');
  }
  if (perimeterFailed) {
    failureReasons.push(
      `周界门禁 (${boundAnalysis?.perimeterPreset || perimeterPreset}) 未通过 (gate_passed=false)`,
    );
  }
  if (identityFailed && verificationEval?.identityReason) {
    failureReasons.push(verificationEval.identityReason);
  }
  if (hasAnalysisWarnings) {
    failureReasons.push(`存在 ${analysisWarnings.length} 条分析任务告警，不能标记为已通过`);
  }

  const verificationBadgeMeta: Record<
    PolicyVerificationState,
    { label: string; detail: string; cls: string }
  > = {
    unverified: {
      label: '未验证',
      detail: '尚未对当前策略执行静态形式化验证',
      cls: 'border-slate-300 bg-slate-100 text-slate-700',
    },
    verifying: {
      label: '验证中',
      detail: '正在调用 analyzer-service 执行静态缺陷扫描、无扩权对比与周界门禁验证...',
      cls: 'border-blue-300 bg-blue-50 text-blue-800 animate-pulse',
    },
    verified: {
      label: `已通过 (${verifiedIdentityLabel})`,
      detail: verificationEval?.verifiedModelHash
        ? '静态校验、无扩权对比、周界门禁均已通过且与服务端已验证线上 model_hash 一致'
        : '候选草稿已通过静态校验、无扩权对比与周界门禁（仅代表候选草稿摘要，尚未发布上线）',
      cls: 'border-emerald-300 bg-emerald-50 text-emerald-800',
    },
    stale_or_failed: {
      label: analysisStale
        ? '已过期或未通过 · 草稿/模型已变更'
        : '已过期或未通过 · 存在风险、告警或门禁未通过',
      detail: analysisStale
        ? '草稿源码、模型哈希或周界预设已修改，历史静态验证结果已失效，请重新验证'
        : failureReasons.length > 0
          ? failureReasons.join('；')
          : '检出阻断性静态缺陷、门禁反例、告警或模型标识异常，须修复或强确认后方可发布',
      cls: analysisStale
        ? 'border-amber-300 bg-amber-50 text-amber-900'
        : 'border-rose-300 bg-rose-50 text-rose-800',
    },
  };

  const waitForJobEnvelope = useCallback(
    async <T,>(jobId: string, signal: AbortSignal): Promise<AnalyzerJobStatus<T>> => {
      return new Promise<AnalyzerJobStatus<T>>((resolve, reject) => {
        if (signal.aborted) {
          reject(new Error('Analysis cancelled'));
          return;
        }
        client.subscribeJobStream<T>(
          jobId,
          {
            onUpdate: () => {},
            onDone: (st) => {
              if (st.status === 'succeeded') {
                resolve(st);
              } else {
                reject(new Error(st.error || `Job ended with status: ${st.status}`));
              }
            },
            onError: (err) => reject(err),
          },
          signal,
        );
      });
    },
    [client],
  );

  const handleExplain = async () => {
    setExplainOpen(true);
    setExplaining(true);
    setStaticError(null);
    try {
      const targetPolicy = isDocEditing ? docDraftSource : draftSource;
      const res = await client.explainPolicy({ policy: targetPolicy });
      setExplainRules(res.rules);
    } catch (err) {
      setStaticError(
        `策略解读失败（analyzer-service）：${err instanceof Error ? err.message : String(err)}`,
      );
      setExplainRules([]);
    } finally {
      setExplaining(false);
    }
  };

  const resolveAuthoritativeCandidateBundle = useCallback(async () => {
    if (multiDocMode === 'enabled' && selectedDocId && isSelectedDocDirty && !candidateAssembled) {
      const valRes = await client.validatePolicyDocument({
        document_id: selectedDocId,
        layer: docDraftLayer,
        enabled: docDraftEnabled,
        priority: docDraftPriority,
        source: docDraftSource,
        bindings: {
          roles: parseCsvTags(docDraftRolesText),
          workspaces: parseCsvTags(docDraftWorkspacesText),
          resource_tags: parseCsvTags(docDraftResourceTagsText),
        },
        replay_diff: false,
      });
      if (!valRes.assembled_source) {
        throw new Error(
          valRes.errors.length > 0
            ? valRes.errors.join('; ')
            : '服务端未能返回候选策略组装结果',
        );
      }
      const nextCandidate = {
        assembledSource: valRes.assembled_source,
        documentSpans: valRes.document_spans ?? [],
        modelHash: valRes.model_hash || '',
      };
      setCandidateAssembled(nextCandidate);
      onDraftChange(nextCandidate.assembledSource);
      return nextCandidate;
    }
    if (candidateAssembled) {
      return candidateAssembled;
    }
    const baseSource =
      multiDocMode === 'enabled'
        ? serverAssembledSource || livePolicy?.assembled_source || livePolicy?.source || draftSource
        : draftSource;
    const baseModelHash =
      multiDocMode !== 'enabled' && livePolicy && draftSource !== livePolicy.source
        ? ''
        : serverModelHash || livePolicy?.model_hash || '';
    return {
      assembledSource: baseSource,
      documentSpans: activeDocumentSpans,
      modelHash: baseModelHash,
    };
  }, [
    activeDocumentSpans,
    candidateAssembled,
    client,
    docDraftEnabled,
    docDraftLayer,
    docDraftPriority,
    docDraftResourceTagsText,
    docDraftRolesText,
    docDraftSource,
    docDraftWorkspacesText,
    draftSource,
    isSelectedDocDirty,
    livePolicy,
    multiDocMode,
    onDraftChange,
    selectedDocId,
    serverAssembledSource,
    serverModelHash,
  ]);

  const handleOpenPanel2WithDraft = async () => {
    setHandoffPending(true);
    setStaticError(null);
    try {
      const candidate = await resolveAuthoritativeCandidateBundle();
      if (candidate.assembledSource && candidate.assembledSource !== draftSource) {
        onDraftChange(candidate.assembledSource);
      }
      onOpenPanel2WithDraft();
    } catch (err) {
      setStaticError(
        `同步候选策略至 Panel 2 失败：${err instanceof Error ? err.message : String(err)}`,
      );
    } finally {
      setHandoffPending(false);
    }
  };

  const handleStaticRiskCheck = async () => {
    activeCheckAbortRef.current?.abort();
    const ac = new AbortController();
    activeCheckAbortRef.current = ac;

    setCheckingStatic(true);
    setStaticError(null);

    try {
      const candidate = await resolveAuthoritativeCandidateBundle();
      if (ac.signal.aborted) return;
      const targetSource = candidate.assembledSource;
      const targetHash = hashText(targetSource);
      const baselineSource =
        serverAssembledSource || livePolicy?.assembled_source || livePolicy?.source || targetSource;
      const candidateModelHash = normalizeOptionalHash(candidate.modelHash) || undefined;
      const currentLiveHash = normalizeOptionalHash(liveModelHash) || undefined;
      const analyzedLiveBundle =
        targetSource === baselineSource &&
        (!candidateModelHash || !currentLiveHash || candidateModelHash === currentLiveHash);
      const requestModelHash = analyzedLiveBundle ? currentLiveHash : undefined;
      const activePreset = perimeterPreset.trim() || null;

      // Submit `validate` WITHOUT perimeter_preset (service warns if preset is passed to validate),
      // `check_no_new_access` against live baseline, and a real `perimeter` job when a preset is selected.
      const [valJob, cmpJob, perimJob] = await Promise.all([
        client.submitAnalyzerJob({
          kind: 'validate',
          policy: targetSource,
          ...(requestModelHash ? { model_hash: requestModelHash } : {}),
        }),
        client.submitAnalyzerJob({
          kind: 'check_no_new_access',
          policy: targetSource,
          existing_policy: baselineSource,
          ...(requestModelHash ? { model_hash: requestModelHash } : {}),
          options: { update_mode: 'live', switch_at: 1 },
        }),
        activePreset
          ? client.submitAnalyzerJob({
              kind: 'perimeter',
              policy: targetSource,
              perimeter_preset: activePreset,
              ...(requestModelHash ? { model_hash: requestModelHash } : {}),
            })
          : Promise.resolve(null),
      ]);

      const [valEnvelope, cmpEnvelope, perimEnvelope] = await Promise.all([
        waitForJobEnvelope<ValidateReport>(valJob.job_id, ac.signal),
        waitForJobEnvelope<ComparisonReport>(cmpJob.job_id, ac.signal),
        perimJob ? waitForJobEnvelope<PerimeterReport>(perimJob.job_id, ac.signal) : Promise.resolve(null),
      ]);
      if (ac.signal.aborted) return;

      const warnings = collectUniqueWarnings(
        valEnvelope.warnings,
        valEnvelope.result?.warnings,
        cmpEnvelope.warnings,
        perimEnvelope?.warnings,
        perimEnvelope?.result?.warnings,
      );

      const provisional: BoundStaticAnalysis = {
        policyHash: targetHash,
        candidateModelHash,
        analyzedLiveBundle,
        perimeterPreset: activePreset,
        validateJob: valEnvelope,
        comparisonJob: cmpEnvelope,
        perimeterJob: perimEnvelope,
        findings: valEnvelope.result?.findings || [],
        comparison: cmpEnvelope.result ?? null,
        perimeter: perimEnvelope?.result ?? null,
        warnings,
      };
      const evaluated = evaluateBoundStaticAnalysis(provisional, currentLiveHash || '');

      onAnalysisComplete({
        ...provisional,
        verifiedModelHash: evaluated.verifiedModelHash,
        modelHash: evaluated.verifiedModelHash || candidateModelHash,
      });
    } catch (err) {
      if (!ac.signal.aborted) {
        setStaticError(
          `静态风险检查失败（请确认 analyzer-service 运行正常或在顶栏开启 Analyzer Mock 回退）：${err instanceof Error ? err.message : String(err)}`,
        );
      }
    } finally {
      if (!ac.signal.aborted) {
        setCheckingStatic(false);
      }
    }
  };

  const handleDryRun = async () => {
    setRunningDryRun(true);
    setPublishStatus(null);
    setPublishWarnings([]);
    try {
      if (isDocEditing && selectedDocId) {
        const res = await client.validatePolicyDocument({
          document_id: selectedDocId,
          layer: docDraftLayer,
          enabled: docDraftEnabled,
          priority: docDraftPriority,
          source: docDraftSource,
          bindings: {
            roles: parseCsvTags(docDraftRolesText),
            workspaces: parseCsvTags(docDraftWorkspacesText),
            resource_tags: parseCsvTags(docDraftResourceTagsText),
          },
          replay_diff: true,
          max_samples: 50,
        });
        setDryRunResult(res);
        if (res.assembled_source) {
          setCandidateAssembled({
            assembledSource: res.assembled_source,
            documentSpans: res.document_spans ?? [],
            modelHash: res.model_hash || effectiveModelHash,
          });
          onDraftChange(res.assembled_source);
        }
      } else {
        const res = await client.validatePolicies({
          source: draftSource,
          replay_diff: true,
          max_samples: 50,
        });
        setDryRunResult(res);
        if (res.assembled_source) {
          setCandidateAssembled({
            assembledSource: res.assembled_source,
            documentSpans: res.document_spans ?? [],
            modelHash: res.model_hash || effectiveModelHash,
          });
        }
      }
    } catch (err) {
      setPublishStatus({
        kind: 'err',
        msg: `Dry-Run 失败：${err instanceof Error ? err.message : String(err)}`,
      });
    } finally {
      setRunningDryRun(false);
    }
  };

  const handlePublish = async () => {
    if (requiresStrongConfirm && forceConfirmText.trim().toUpperCase() !== 'CONFIRM') {
      return;
    }
    setPublishing(true);
    setPublishStatus(null);
    try {
      if (isDocEditing && selectedDocId) {
        const res = await client.upsertPolicyDocument(selectedDocId, {
          layer: docDraftLayer,
          description: docDraftDescription.trim(),
          enabled: docDraftEnabled,
          priority: docDraftPriority,
          source: docDraftSource,
          bindings: {
            roles: parseCsvTags(docDraftRolesText),
            workspaces: parseCsvTags(docDraftWorkspacesText),
            resource_tags: parseCsvTags(docDraftResourceTagsText),
          },
          expected_generation: effectiveGeneration,
          author: publishAuthor.trim() || undefined,
          comment: publishComment.trim() || undefined,
        });
        setPublishOpen(false);
        setForceConfirmText('');
        setPublishComment('');
        setPublishWarnings(res.warnings || []);
        hydrateDocDraft(res.document);
        docDirtyRef.current = false;
        setPublishStatus({
          kind: 'ok',
          msg: `策略文档 "${res.document.id}" 保存并热下发成功：当前版本 gen-${res.generation}${res.model_hash ? ` (model:${shortHash(res.model_hash)})` : ''}（总计 ${res.total_rule_count} 条规则，重放 ${res.replayed_events} 条保留事件）`,
        });
        await onPolicyUpdated();
        await loadDocuments(res.document.id);
      } else {
        const res = await client.putPolicies({
          source: draftSource,
          expected_generation: livePolicy?.generation,
          author: publishAuthor.trim() || undefined,
          comment: publishComment.trim() || undefined,
        });
        setPublishOpen(false);
        setForceConfirmText('');
        setPublishComment('');
        setPublishWarnings(res.warnings || []);
        setPublishStatus({
          kind: 'ok',
          msg: `原子热下发成功：当前版本 gen-${res.generation}${res.model_hash ? ` (model:${shortHash(res.model_hash)})` : ''}（重放 ${res.replayed_events} 条保留事件）`,
        });
        await onPolicyUpdated();
      }
    } catch (err) {
      if (
        err instanceof GrimselApiError &&
        (err.status === 409 || err.code === 'POLICY_GENERATION_CONFLICT')
      ) {
        setPublishOpen(false);
        try {
          if (isDocEditing && selectedDocId) {
            const [latestDoc, latestPol] = await Promise.all([
              client.getPolicyDocument(selectedDocId),
              client.getPolicies(),
            ]);
            setConflictDiffSource({
              serverGen: latestPol.generation,
              serverSource: latestDoc.source,
              docId: selectedDocId,
            });
          } else {
            const latest = await client.getPolicies();
            setConflictDiffSource({ serverGen: latest.generation, serverSource: latest.source });
          }
        } catch {
          // ignore secondary fetch failure
        }
        setPublishStatus({
          kind: 'err',
          msg: `409 版本冲突：${err.message}，请对比最新线上版本后再合并发布。`,
        });
      } else {
        setPublishStatus({
          kind: 'err',
          msg: `热下发失败：${err instanceof Error ? err.message : String(err)}`,
        });
      }
    } finally {
      setPublishing(false);
    }
  };

  const handleToggleDocument = async (doc: PolicyDocumentSummary) => {
    setTogglingDocId(doc.id);
    setPublishStatus(null);
    try {
      const nextEnabled = !doc.enabled;
      const res = await client.togglePolicyDocument(doc.id, {
        enabled: nextEnabled,
        expected_generation: effectiveGeneration,
        author: publishAuthor.trim() || undefined,
        comment: `${nextEnabled ? '启用' : '停用'}策略文档 ${doc.id}`,
      });
      if (selectedDocId === doc.id) {
        setDocDraftEnabled(res.document.enabled);
        setSelectedDocDetail(res.document);
      }
      setPublishWarnings(res.warnings || []);
      setPublishStatus({
        kind: 'ok',
        msg: `已${nextEnabled ? '启用' : '停用'}策略文档 "${doc.id}"：当前版本 gen-${res.generation}（总计 ${res.total_rule_count} 条生效规则）`,
      });
      await onPolicyUpdated();
      await loadDocuments(selectedDocId);
    } catch (err) {
      setPublishStatus({
        kind: 'err',
        msg: `切换策略文档状态失败：${err instanceof Error ? err.message : String(err)}`,
      });
    } finally {
      setTogglingDocId(null);
    }
  };

  const handleCreateDocument = async (e: React.FormEvent) => {
    e.preventDefault();
    const id = createId.trim();
    if (!isValidPolicyDocumentId(id)) {
      setCreateError(
        '文档 ID 仅允许 1-128 位字母、数字、点、下划线或连字符，不能为 "."、".." 或保留名称 "validate"。',
      );
      return;
    }
    if (docList.some((d) => d.id === id)) {
      setCreateError(`策略文档 "${id}" 已存在，请更换 ID。`);
      return;
    }
    const prio = Number(createPriority);
    if (!Number.isFinite(prio)) {
      setCreateError('优先级须为整数。');
      return;
    }
    const source = createUseStarter
      ? getStarterPolicyTemplate(createLayer, id)
      : createCustomSource;
    if (!source.trim()) {
      setCreateError('初始策略源码不能为空。');
      return;
    }

    setCreatingDoc(true);
    setCreateError(null);
    try {
      const res = await client.upsertPolicyDocument(id, {
        layer: createLayer,
        description: createDescription.trim(),
        enabled: createEnabled,
        priority: Math.trunc(prio),
        source,
        bindings: {
          roles: parseCsvTags(createRolesText),
          workspaces: parseCsvTags(createWorkspacesText),
          resource_tags: parseCsvTags(createResTagsText),
        },
        expected_generation: effectiveGeneration,
        author: publishAuthor.trim() || undefined,
        comment: `创建策略文档 ${id}`,
      });
      setCreateOpen(false);
      setCreateId('');
      setCreateDescription('');
      setCreateCustomSource('');
      setCreateRolesText('');
      setCreateWorkspacesText('');
      setCreateResTagsText('');
      setSelectedView('doc');
      setSelectedDocId(res.document.id);
      hydrateDocDraft(res.document);
      docDirtyRef.current = false;
      setPublishWarnings(res.warnings || []);
      setPublishStatus({
        kind: 'ok',
        msg: `策略文档 "${res.document.id}" 创建并热下发成功：当前版本 gen-${res.generation}`,
      });
      await onPolicyUpdated();
      await loadDocuments(res.document.id);
    } catch (err) {
      setCreateError(err instanceof Error ? err.message : String(err));
    } finally {
      setCreatingDoc(false);
    }
  };

  const handleDeleteDocument = async () => {
    if (!deleteTargetDoc) return;
    setDeletingDoc(true);
    setPublishStatus(null);
    try {
      const targetId = deleteTargetDoc.id;
      const res = await client.deletePolicyDocument(targetId, {
        expected_generation: effectiveGeneration,
        author: publishAuthor.trim() || undefined,
        comment: deleteComment.trim() || `删除策略文档 ${targetId}`,
      });
      setDeleteTargetDoc(null);
      setDeleteComment('');
      if (selectedDocId === targetId) {
        docDirtyRef.current = false;
        setSelectedDocId(null);
      }
      setPublishWarnings(res.warnings || []);
      setPublishStatus({
        kind: 'ok',
        msg: `已删除策略文档 "${res.deleted_id}"：当前版本 gen-${res.generation}（剩余 ${res.total_rule_count} 条生效规则）`,
      });
      await onPolicyUpdated();
      await loadDocuments(selectedDocId === targetId ? null : selectedDocId);
    } catch (err) {
      setPublishStatus({
        kind: 'err',
        msg: `删除策略文档失败：${err instanceof Error ? err.message : String(err)}`,
      });
    } finally {
      setDeletingDoc(false);
    }
  };

  const openHistoryDrawer = async () => {
    setHistoryOpen(true);
    try {
      const list = await client.getPolicyHistory();
      setHistoryList(list);
      if (list.length >= 2) {
        setLeftGen(list[1].generation);
        setRightGen(list[0].generation);
      } else if (list.length === 1) {
        setLeftGen(list[0].generation);
        setRightGen(list[0].generation);
      }
    } catch (err) {
      setPublishStatus({
        kind: 'err',
        msg: `加载策略历史失败：${err instanceof Error ? err.message : String(err)}`,
      });
    }
  };

  useEffect(() => {
    if (!historyOpen) return;
    if (leftGen !== null) {
      void client.getPolicyHistoryDetail(leftGen).then(setLeftDetail).catch(() => {});
    }
    if (rightGen !== null) {
      void client.getPolicyHistoryDetail(rightGen).then(setRightDetail).catch(() => {});
    }
  }, [client, historyOpen, leftGen, rightGen]);

  const handleRollback = async (targetGen: number) => {
    setRollingBack(true);
    try {
      const res = await client.rollbackPolicies({
        target_generation: targetGen,
        expected_generation: effectiveGeneration,
        author: publishAuthor.trim() || 'console-operator',
        comment: `Console rollback to gen-${targetGen}`,
      });
      setHistoryOpen(false);
      docDirtyRef.current = false;
      setPublishStatus({
        kind: 'ok',
        msg: `回滚成功：已从 gen-${res.restored_from} 恢复为最新 gen-${res.generation}`,
      });
      await onPolicyUpdated();
      if (multiDocMode === 'enabled') {
        await loadDocuments(null);
      }
    } catch (err) {
      setPublishStatus({
        kind: 'err',
        msg: `回滚失败：${err instanceof Error ? err.message : String(err)}`,
      });
    } finally {
      setRollingBack(false);
    }
  };

  const insertDemoUnsafeRule = () => {
    const snippet = `\n@id("uncond_shell_spawn")\n@description("UNSAFE TEST: unconditional shell:spawn bypassing temporal approval")\npermit (principal, action == Box::Action::"shell:spawn", resource);\n`;
    if (isDocEditing && selectedDocId) {
      if (!docDraftSource.includes('uncond_shell_spawn')) {
        handleDocSourceChange(docDraftSource + snippet);
      }
      return;
    }
    if (!draftSource.includes('uncond_shell_spawn')) {
      onDraftChange(draftSource + snippet);
    }
  };

  const isDirty =
    multiDocMode === 'enabled'
      ? isSelectedDocDirty
      : livePolicy
        ? draftSource !== livePolicy.source
        : false;

  const groupedDocs = useMemo(() => {
    const map: Record<PolicyLayer, PolicyDocumentSummary[]> = {
      global: [],
      role: [],
      workspace: [],
      resource: [],
    };
    for (const doc of docList) {
      if (map[doc.layer]) {
        map[doc.layer].push(doc);
      }
    }
    return map;
  }, [docList]);

  const enabledRuleTotal = useMemo(
    () => docList.filter((d) => d.enabled).reduce((acc, d) => acc + d.rule_count, 0),
    [docList],
  );

  return (
    <div className="space-y-4">
      {/* Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-200 bg-white px-4 py-3">
        <div className="flex flex-wrap items-center gap-2 text-xs">
          <span className="font-semibold text-slate-900">Dogwood 策略工作台 (.dw)</span>
          {livePolicy && (
            <span className="rounded border border-slate-200 bg-slate-50 px-2 py-0.5 font-mono text-[11px] text-slate-700">
              线上 gen-{livePolicy.generation} ·{' '}
              {liveModelHash
                ? `model:${shortHash(liveModelHash)}`
                : shortHash(livePolicy.policy_hash)}{' '}
              · {livePolicy.rule_count} 规则
            </span>
          )}
          {candidateAssembled?.modelHash && candidateAssembled.modelHash !== liveModelHash && (
            <span
              data-testid="policy-candidate-digest"
              className="rounded border border-sky-200 bg-sky-50 px-2 py-0.5 font-mono text-[11px] text-sky-800"
            >
              候选 digest:{shortHash(candidateAssembled.modelHash)}
            </span>
          )}
          <span
            data-testid="policy-verification-status"
            data-verification-state={verificationState}
            title={verificationBadgeMeta[verificationState].detail}
            className={`inline-flex items-center gap-1 rounded border px-2 py-0.5 text-[11px] font-medium ${verificationBadgeMeta[verificationState].cls}`}
          >
            验证状态：{verificationBadgeMeta[verificationState].label}
          </span>
          {multiDocMode === 'enabled' && (
            <span className="rounded border border-indigo-200 bg-indigo-50 px-2 py-0.5 text-[11px] font-medium text-indigo-800">
              分层多文档 ({docList.filter((d) => d.enabled).length}/{docList.length} 启用)
            </span>
          )}
          {isDirty && (
            <span className="rounded border border-amber-300 bg-amber-50 px-2 py-0.5 text-[11px] font-medium text-amber-800">
              草稿未发布
            </span>
          )}
          {isDirty && (
            <button
              type="button"
              onClick={() => {
                if (multiDocMode === 'enabled' && selectedDocDetail) {
                  hydrateDocDraft(selectedDocDetail);
                  const liveBundle =
                    serverAssembledSource || livePolicy?.assembled_source || livePolicy?.source;
                  if (liveBundle) onDraftChange(liveBundle);
                } else if (livePolicy) {
                  onDraftChange(livePolicy.source);
                }
                setCandidateAssembled(null);
                setDryRunResult(null);
                setPublishWarnings([]);
                onClearSpanDriftWarning?.();
              }}
              className="text-[11px] text-slate-500 hover:text-slate-800 hover:underline"
            >
              还原为线上版
            </button>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {client.isDboxMock() && !isCompiledReadOnly && (
            <button
              type="button"
              onClick={insertDemoUnsafeRule}
              className="rounded border border-dashed border-amber-400 bg-amber-50/70 px-2.5 py-1.5 text-xs font-medium text-amber-900 hover:bg-amber-100"
              title="在末尾插入无条件放行 shell:spawn 规则，便于测试源码行号标红与无扩权门禁"
            >
              + 插入演示越权规则
            </button>
          )}
          <button
            type="button"
            onClick={() => void handleExplain()}
            className="inline-flex items-center gap-1.5 rounded border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
          >
            <BookOpen className="h-3.5 w-3.5" />
            策略解读
          </button>
          <label className="inline-flex items-center gap-1 text-[11px] text-slate-600">
            <span>周界预设</span>
            <select
              aria-label="周界门禁预设"
              value={perimeterPreset}
              onChange={(e) => setPerimeterPreset(e.target.value)}
              className="rounded border border-slate-300 bg-white px-2 py-1 font-mono text-[11px] text-slate-700"
            >
              <option value="grimsel-standard">grimsel-standard</option>
              <option value="">不执行周界</option>
            </select>
          </label>
          <button
            type="button"
            disabled={checkingStatic || (isDocEditing ? !docDraftSource.trim() : !draftSource.trim())}
            onClick={() => void handleStaticRiskCheck()}
            className="inline-flex items-center gap-1.5 rounded border border-blue-300 bg-blue-50 px-3 py-1.5 text-xs font-medium text-blue-800 hover:bg-blue-100 disabled:opacity-50"
          >
            <ShieldCheck className="h-3.5 w-3.5" />
            {checkingStatic ? '静态分析中...' : '静态风险检查'}
          </button>
          <button
            type="button"
            disabled={runningDryRun || (!isDocEditing && !draftSource.trim())}
            onClick={() => void handleDryRun()}
            className="inline-flex items-center gap-1.5 rounded border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50"
          >
            <Play className="h-3.5 w-3.5" />
            {runningDryRun ? '回放中...' : 'Dry-Run 回放 Diff'}
          </button>
          <button
            type="button"
            onClick={() => void openHistoryDrawer()}
            className="inline-flex items-center gap-1.5 rounded border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
          >
            <History className="h-3.5 w-3.5" />
            版本历史与回滚
          </button>
          <button
            type="button"
            disabled={isCompiledReadOnly}
            title={isCompiledReadOnly ? '请从左侧选择具体策略文档进行编辑与下发' : undefined}
            onClick={() => {
              setPublishOpen(true);
              setForceConfirmText('');
            }}
            className="inline-flex items-center gap-1.5 rounded bg-slate-900 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-slate-800 disabled:cursor-not-allowed disabled:opacity-45"
          >
            <UploadCloud className="h-3.5 w-3.5" />
            {isDocEditing ? '保存并热下发' : '原子热下发'}
          </button>
        </div>
      </div>

      {spanDriftWarning && (
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-amber-300 bg-amber-50 px-4 py-2.5 text-xs text-amber-950">
          <span>{spanDriftWarning}</span>
          <div className="flex items-center gap-2">
            {livePolicy && (
              <button
                type="button"
                onClick={() => {
                  onDraftChange(livePolicy.source);
                  if (multiDocMode === 'enabled') setSelectedView('compiled');
                  onClearSpanDriftWarning?.();
                }}
                className="rounded border border-amber-400 bg-white px-2.5 py-1 font-medium text-amber-900 hover:bg-amber-100"
              >
                加载线上现役版本对照
              </button>
            )}
            <button
              type="button"
              onClick={() => onClearSpanDriftWarning?.()}
              className="text-[11px] underline"
            >
              忽略
            </button>
          </div>
        </div>
      )}

      {publishStatus && (
        <div
          className={`flex items-center justify-between rounded-lg border px-4 py-2.5 text-xs ${
            publishStatus.kind === 'ok'
              ? 'border-emerald-200 bg-emerald-50 text-emerald-900'
              : 'border-rose-200 bg-rose-50 text-rose-900'
          }`}
        >
          <span>{publishStatus.msg}</span>
          <button
            type="button"
            onClick={() => setPublishStatus(null)}
            className="text-[11px] underline"
          >
            关闭
          </button>
        </div>
      )}

      {publishWarnings.length > 0 && (
        <div className="rounded-lg border border-amber-300 bg-amber-50 px-4 py-2.5 text-xs text-amber-950">
          <div className="font-semibold">元数据漂移与编译提醒 ({publishWarnings.length})：</div>
          <ul className="mt-1 list-disc space-y-0.5 pl-4 text-[11px]">
            {publishWarnings.map((w, i) => (
              <li key={i}>{w}</li>
            ))}
          </ul>
        </div>
      )}

      {staticError && (
        <div className="rounded-lg border border-amber-300 bg-amber-50 px-4 py-2.5 text-xs text-amber-950">
          {staticError}
        </div>
      )}

      {/* Main Split: Optional Left Document Navigator + Editor + Right Diagnostics */}
      <div
        className={`grid grid-cols-1 gap-4 ${
          multiDocMode === 'enabled' ? 'xl:grid-cols-12' : 'lg:grid-cols-3'
        }`}
      >
        {/* Left Layered Policy Document Navigator */}
        {multiDocMode === 'enabled' && (
          <aside
            aria-label="分层策略文档导航"
            className="flex h-[540px] flex-col rounded-lg border border-slate-200 bg-white xl:col-span-3"
          >
            <div className="flex items-center justify-between border-b border-slate-200 px-3 py-2.5">
              <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-900">
                <Layers className="h-3.5 w-3.5 text-indigo-600" />
                分层策略目录
              </div>
              <button
                type="button"
                onClick={() => {
                  setCreateError(null);
                  setCreateOpen(true);
                }}
                className="inline-flex items-center gap-1 rounded border border-slate-300 bg-white px-2 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-50"
              >
                <Plus className="h-3 w-3" />
                新建策略文件
              </button>
            </div>

            {/* Read-only Compiled Bundle entry */}
            <div className="border-b border-slate-200 p-2">
              <button
                type="button"
                onClick={handleSelectCompiledBundle}
                className={`flex w-full items-center justify-between rounded-md border px-2.5 py-2 text-left text-xs transition ${
                  selectedView === 'compiled'
                    ? 'border-blue-500 bg-blue-50 text-blue-950 ring-1 ring-blue-500/20'
                    : 'border-slate-200 bg-slate-50 text-slate-700 hover:border-slate-300 hover:bg-slate-100/70'
                }`}
              >
                <div className="min-w-0">
                  <div className="flex items-center gap-1.5 font-semibold">
                    <Eye className="h-3.5 w-3.5 shrink-0 text-blue-600" />
                    <span className="truncate">合并生效策略</span>
                  </div>
                  <div className="mt-0.5 font-mono text-[10px] text-slate-500">
                    Compiled Bundle · {enabledRuleTotal} 规则
                  </div>
                </div>
                <span className="shrink-0 rounded border border-slate-300 bg-white px-1.5 py-0.5 font-mono text-[10px] text-slate-600">
                  只读
                </span>
              </button>
            </div>

            {/* Documents grouped by layer */}
            <div className="flex-1 space-y-3 overflow-y-auto p-2.5">
              {POLICY_LAYER_LIST.map((layer) => {
                const meta = POLICY_LAYER_META[layer];
                const items = groupedDocs[layer];
                return (
                  <div key={layer} className="space-y-1">
                    <div className="flex items-center justify-between px-1 text-[11px]">
                      <span className="flex items-center gap-1.5 font-semibold text-slate-700">
                        <span className={`h-2 w-2 rounded-full ${meta.dotClass}`} />
                        {meta.label}
                      </span>
                      <span className="font-mono text-[10px] text-slate-400">{items.length}</span>
                    </div>

                    {items.length === 0 ? (
                      <div className="rounded border border-dashed border-slate-200 px-2.5 py-1.5 text-[11px] text-slate-400">
                        暂无该层策略文档
                      </div>
                    ) : (
                      <div className="space-y-1">
                        {items.map((doc) => {
                          const isSelected = selectedView === 'doc' && selectedDocId === doc.id;
                          return (
                            <div
                              key={doc.id}
                              className={`rounded-md border p-2 transition ${
                                isSelected
                                  ? 'border-slate-900 bg-slate-900/5 ring-1 ring-slate-900/10'
                                  : 'border-slate-200 bg-white hover:border-slate-300'
                              } ${!doc.enabled ? 'opacity-65' : ''}`}
                            >
                              <div className="flex items-start justify-between gap-1.5">
                                <button
                                  type="button"
                                  onClick={() => void handleSelectDocument(doc.id)}
                                  className="min-w-0 flex-1 text-left"
                                >
                                  <div className="flex items-center gap-1.5">
                                    <FileCode2 className="h-3.5 w-3.5 shrink-0 text-slate-500" />
                                    <span className="truncate font-mono text-xs font-semibold text-slate-900">
                                      {doc.id}
                                    </span>
                                  </div>
                                  {doc.description && (
                                    <div className="mt-0.5 truncate text-[11px] text-slate-500">
                                      {doc.description}
                                    </div>
                                  )}
                                </button>

                                <div className="flex shrink-0 items-center gap-1">
                                  <button
                                    type="button"
                                    role="switch"
                                    aria-checked={doc.enabled}
                                    aria-label={`切换启用策略文档 ${doc.id}`}
                                    disabled={togglingDocId === doc.id}
                                    onClick={() => void handleToggleDocument(doc)}
                                    title={doc.enabled ? '已启用，点击停用' : '已停用，点击启用'}
                                    className={`relative inline-flex h-4 w-7 items-center rounded-full transition ${
                                      doc.enabled ? 'bg-emerald-500' : 'bg-slate-300'
                                    } disabled:opacity-50`}
                                  >
                                    <span
                                      className={`inline-block h-3 w-3 transform rounded-full bg-white shadow-xs transition ${
                                        doc.enabled ? 'translate-x-3.5' : 'translate-x-0.5'
                                      }`}
                                    />
                                  </button>
                                  <button
                                    type="button"
                                    aria-label={`删除策略文档 ${doc.id}`}
                                    onClick={() => {
                                      setDeleteTargetDoc(doc);
                                      setDeleteComment('');
                                    }}
                                    className="rounded p-1 text-slate-400 hover:bg-rose-50 hover:text-rose-600"
                                    title={`删除 ${doc.id}`}
                                  >
                                    <Trash2 className="h-3 w-3" />
                                  </button>
                                </div>
                              </div>

                              <div className="mt-1.5 flex flex-wrap items-center gap-1 text-[10px]">
                                <span
                                  className={`rounded border px-1 py-0.2 font-mono ${meta.badgeClass}`}
                                >
                                  P{doc.priority}
                                </span>
                                <span className="rounded bg-slate-100 px-1.5 py-0.2 font-mono text-slate-600">
                                  {doc.rule_count} 规则
                                </span>
                                <span className="rounded bg-slate-100 px-1.5 py-0.2 font-mono text-slate-500">
                                  v{doc.version}
                                </span>
                                {(() => {
                                  const sp = activeDocumentSpans.find((s) => s.id === doc.id);
                                  return sp ? (
                                    <span
                                      className="rounded border border-sky-200 bg-sky-50 px-1.5 py-0.2 font-mono text-sky-700"
                                      title="服务端计算的合并策略起止行号"
                                    >
                                      L{sp.start_line}–L{sp.end_line}
                                    </span>
                                  ) : null;
                                })()}
                                {!doc.enabled && (
                                  <span className="rounded bg-amber-100 px-1.5 py-0.2 text-amber-800">
                                    已停用
                                  </span>
                                )}
                              </div>
                            </div>
                          );
                        })}
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          </aside>
        )}

        {/* Center Editor */}
        <div
          className={`space-y-2 ${
            multiDocMode === 'enabled' ? 'xl:col-span-6' : 'lg:col-span-2'
          }`}
        >
          {isCompiledReadOnly && (
            <div className="space-y-2 rounded-lg border border-blue-200 bg-blue-50 px-3.5 py-2 text-xs text-blue-950">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-1.5">
                  <Eye className="h-3.5 w-3.5 shrink-0 text-blue-700" />
                  <span>
                    <strong>合并生效策略（Compiled Bundle · 服务端单点组装 · 只读）</strong>
                    ：按 Global → Role → Workspace → Resource 确定性顺序由服务端组装，行号映射与{' '}
                    <code className="font-mono">model_hash</code> 严格一致。
                  </span>
                </div>
                {docList.length > 0 && (
                  <button
                    type="button"
                    onClick={() => void handleSelectDocument(selectedDocId || docList[0].id)}
                    className="shrink-0 rounded border border-blue-300 bg-white px-2 py-0.5 text-[11px] font-medium text-blue-800 hover:bg-blue-100"
                  >
                    返回文档编辑
                  </button>
                )}
              </div>
              {activeDocumentSpans.length > 0 && (
                <div className="flex flex-wrap items-center gap-1.5 border-t border-blue-200/70 pt-1.5 font-mono text-[10px]">
                  <span className="text-blue-700">服务端行号映射 (document_spans)：</span>
                  {activeDocumentSpans.map((sp) => (
                    <span
                      key={sp.id}
                      className="rounded border border-blue-200 bg-white px-1.5 py-0.5 text-blue-900"
                    >
                      {sp.id} L{sp.start_line}–L{sp.end_line}
                    </span>
                  ))}
                </div>
              )}
            </div>
          )}

          {isDocEditing && selectedDocId && (
            <div className="rounded-lg border border-slate-200 bg-white px-3.5 py-2.5 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-mono font-semibold text-slate-900">{selectedDocId}</span>
                  <span
                    className={`rounded border px-1.5 py-0.5 font-mono text-[10px] ${POLICY_LAYER_META[docDraftLayer].badgeClass}`}
                  >
                    {POLICY_LAYER_META[docDraftLayer].shortLabel}
                  </span>
                  {selectedDocDetail && (
                    <span className="font-mono text-[11px] text-slate-400">
                      v{selectedDocDetail.version} · {shortHash(selectedDocDetail.policy_hash)}
                    </span>
                  )}
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <label className="inline-flex items-center gap-1 text-[11px] text-slate-600">
                    层级
                    <select
                      aria-label="文档策略层级"
                      value={docDraftLayer}
                      onChange={(e) => handleDocLayerChange(e.target.value as PolicyLayer)}
                      className="rounded border border-slate-200 bg-white px-1.5 py-0.5 text-[11px]"
                    >
                      {POLICY_LAYER_LIST.map((l) => (
                        <option key={l} value={l}>
                          {POLICY_LAYER_META[l].shortLabel}
                        </option>
                      ))}
                    </select>
                  </label>
                  <label className="inline-flex items-center gap-1 text-[11px] text-slate-600">
                    优先级
                    <input
                      type="number"
                      aria-label="文档优先级"
                      value={docDraftPriority}
                      onChange={(e) => handleDocPriorityChange(Number(e.target.value))}
                      className="w-16 rounded border border-slate-200 px-1.5 py-0.5 font-mono text-[11px]"
                    />
                  </label>
                </div>
              </div>

              <div className="mt-2 space-y-2">
                <input
                  type="text"
                  aria-label="文档描述"
                  value={docDraftDescription}
                  onChange={(e) => setDocDraftDescription(e.target.value)}
                  placeholder="策略文档用途说明..."
                  className="w-full rounded border border-slate-200 px-2 py-1 text-[11px] focus:border-blue-500 focus:outline-none"
                />
                <div className="rounded border border-slate-100 bg-slate-50/80 p-2">
                  <div className="mb-1 flex flex-wrap items-center justify-between gap-1 text-[10px]">
                    <span className="font-semibold text-slate-700">
                      关联对象（治理元数据）
                    </span>
                    <span className="text-slate-500">
                      仅用于目录归类与漂移提醒，实际授权与拦截由 .dw 规则正文执行
                    </span>
                  </div>
                  <div className="grid grid-cols-3 gap-1.5">
                    <label className="block">
                      <span className="mb-0.5 block text-[10px] text-slate-500">关联角色</span>
                      <input
                        type="text"
                        aria-label="关联角色"
                        value={docDraftRolesText}
                        onChange={(e) => setDocDraftRolesText(e.target.value)}
                        placeholder="coder, env-redactor"
                        className="w-full rounded border border-slate-200 bg-white px-2 py-1 font-mono text-[10px] focus:border-blue-500 focus:outline-none"
                      />
                    </label>
                    <label className="block">
                      <span className="mb-0.5 block text-[10px] text-slate-500">关联工作区</span>
                      <input
                        type="text"
                        aria-label="关联工作区"
                        value={docDraftWorkspacesText}
                        onChange={(e) => setDocDraftWorkspacesText(e.target.value)}
                        placeholder="pay-service"
                        className="w-full rounded border border-slate-200 bg-white px-2 py-1 font-mono text-[10px] focus:border-blue-500 focus:outline-none"
                      />
                    </label>
                    <label className="block">
                      <span className="mb-0.5 block text-[10px] text-slate-500">关联资源</span>
                      <input
                        type="text"
                        aria-label="关联资源"
                        value={docDraftResourceTagsText}
                        onChange={(e) => setDocDraftResourceTagsText(e.target.value)}
                        placeholder="res:migrations"
                        className="w-full rounded border border-slate-200 bg-white px-2 py-1 font-mono text-[10px] focus:border-blue-500 focus:outline-none"
                      />
                    </label>
                  </div>
                </div>
              </div>
            </div>
          )}

          {loadingDoc && isDocEditing ? (
            <div className="flex h-[450px] items-center justify-center rounded border border-slate-200 bg-white text-xs text-slate-400">
              正在加载策略文档源码...
            </div>
          ) : (
            <DogwoodCodeEditor
              value={
                isCompiledReadOnly
                  ? compiledDisplaySource
                  : isDocEditing
                    ? docDraftSource
                    : draftSource
              }
              onChange={
                isCompiledReadOnly
                  ? undefined
                  : isDocEditing
                    ? handleDocSourceChange
                    : onDraftChange
              }
              readOnly={isCompiledReadOnly}
              findings={isDocEditing ? editorFindings : activeFindings}
              jumpTarget={isDocEditing ? null : jumpTarget}
              height={multiDocMode === 'enabled' ? '450px' : '500px'}
            />
          )}
        </div>

        {/* Right Side Panel: Static Diagnostics & No-New-Access Summary */}
        <div
          className={`flex flex-col rounded-lg border border-slate-200 bg-white ${
            multiDocMode === 'enabled' ? 'h-[540px] xl:col-span-3' : 'h-[500px]'
          }`}
        >
          <div className="flex items-center justify-between border-b border-slate-200 px-3.5 py-2.5">
            <span className="text-xs font-semibold text-slate-800">
              静态诊断标记 ({activeFindings.length})
            </span>
            <button
              type="button"
              disabled={handoffPending}
              onClick={() => void handleOpenPanel2WithDraft()}
              className="text-[11px] font-medium text-blue-600 hover:underline disabled:opacity-50"
            >
              {handoffPending ? '同步候选策略中...' : '在 Panel 2 深度分析 →'}
            </button>
          </div>

          {analysisStale && (
            <div className="border-b border-amber-200 bg-amber-50 px-3.5 py-2 text-[11px] text-amber-900">
              草稿源码、模型哈希或周界预设已修改，历史静态分析与门禁结果已自动失效。请重新点击“静态风险检查”。
            </div>
          )}

          {analysisFresh && verificationEval && (
            <div
              data-testid="policy-verification-summary"
              className="space-y-1 border-b border-slate-200 bg-slate-50/70 px-3.5 py-2 text-[11px]"
            >
              <div className="flex flex-wrap items-center justify-between gap-1">
                <span className="font-medium text-slate-700">验证身份摘要</span>
                <span
                  data-testid="policy-verification-identity"
                  className={`font-mono text-[10px] ${
                    verificationEval.identityVerified ? 'text-slate-600' : 'font-semibold text-rose-700'
                  }`}
                >
                  {verificationEval.verifiedModelHash
                    ? `verified model:${shortHash(verificationEval.verifiedModelHash)}`
                    : `candidate:${shortHash(verificationEval.candidateDigest)}`}
                </span>
              </div>
              {identityFailed && verificationEval.identityReason && (
                <div
                  data-testid="policy-verification-identity-error"
                  className="rounded border border-rose-200 bg-rose-50 px-2 py-1 text-[11px] text-rose-800"
                >
                  {verificationEval.identityReason}
                </div>
              )}
              <div className="flex flex-wrap items-center gap-1.5 text-[10px]">
                <span
                  data-testid="policy-validate-clean"
                  className={`rounded border px-1.5 py-0.5 font-mono ${
                    verificationEval.validatePassed
                      ? 'border-emerald-200 bg-emerald-50 text-emerald-800'
                      : 'border-rose-200 bg-rose-50 text-rose-800'
                  }`}
                >
                  validate.clean={String(boundAnalysis?.validateJob?.result?.clean ?? false)}
                </span>
                {verificationEval.perimeterRequired && (
                  <span
                    data-testid="policy-perimeter-gate"
                    className={`rounded border px-1.5 py-0.5 font-mono ${
                      verificationEval.perimeterPassed
                        ? 'border-emerald-200 bg-emerald-50 text-emerald-800'
                        : 'border-rose-200 bg-rose-50 text-rose-800'
                    }`}
                  >
                    perimeter.gate_passed={String(boundAnalysis?.perimeterJob?.gate_passed ?? false)}
                  </span>
                )}
              </div>
            </div>
          )}

          {analysisWarnings.length > 0 && (
            <div
              data-testid="policy-verification-warnings"
              className="border-b border-amber-300 bg-amber-50 px-3.5 py-2 text-[11px] text-amber-950"
            >
              <div className="font-semibold">
                分析任务告警 ({analysisWarnings.length})：存在告警时不会授予“已通过”状态
              </div>
              <ul className="mt-1 list-disc space-y-0.5 pl-4">
                {analysisWarnings.map((w, idx) => (
                  <li key={idx}>{w}</li>
                ))}
              </ul>
            </div>
          )}

          {perimeterReport && perimeterFailed && (
            <div
              data-testid="policy-perimeter-violations"
              className="border-b border-rose-200 bg-rose-50 px-3.5 py-2 text-[11px] text-rose-900"
            >
              <div className="font-semibold">
                周界门禁拦截 ({boundAnalysis?.perimeterPreset || perimeterPreset})：
                {perimeterReport.violations.length > 0
                  ? `发现 ${perimeterReport.violations.length} 项越界`
                  : 'gate_passed=false'}
              </div>
              {perimeterReport.violations.length > 0 && (
                <ul className="mt-1 list-disc space-y-0.5 pl-4">
                  {perimeterReport.violations.map((v, idx) => (
                    <li key={`${v.dimension}-${v.check_id ?? idx}`}>
                      [{v.dimension}] {v.message}
                    </li>
                  ))}
                </ul>
              )}
            </div>
          )}

          {comparisonReport && aggregatedVerdict && (
            <div className="border-b border-slate-200 bg-slate-50 px-3.5 py-2.5 text-xs">
              <div className="flex items-center justify-between gap-2">
                <span className="font-medium text-slate-700">无扩权门禁 (LiveUpdate)</span>
                <GreenlightBadge verdict={aggregatedVerdict} showZh={false} />
              </div>
              {aggregatedVerdict === 'not-verified' && (
                <p className="mt-1 text-[11px] text-rose-700">
                  检出已验真扩权反例（TraceWitness），发布前须修复或强确认。
                </p>
              )}
              {aggregatedVerdict === 'inconclusive' && (
                <p className="mt-1 text-[11px] text-amber-900">
                  存在有界未决环境（Inconclusive），严禁视为绿色通过。
                </p>
              )}
            </div>
          )}

          <div className="flex-1 divide-y divide-slate-100 overflow-y-auto">
            {activeFindings.length === 0 ? (
              <div className="flex h-full flex-col items-center justify-center p-6 text-center text-xs text-slate-500">
                <CheckCircle2 className="mb-2 h-6 w-6 text-slate-300" />
                {analysisStale
                  ? '旧诊断标记已清空，请对当前修改后的草稿重新执行静态风险检查。'
                  : '点击“静态风险检查”调用 analyzer-service 扫描 6 类缺陷并在源码对应行列号标注波浪线。'}
              </div>
            ) : (
              activeFindings.map((f, idx) => (
                <button
                  key={f.finding_hash || `${f.kind}-${idx}`}
                  type="button"
                  onClick={() => f.span && onJumpToSpan(f.span)}
                  className="block w-full px-3.5 py-3 text-left text-xs hover:bg-slate-50"
                >
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex items-center gap-1.5">
                      <SeverityBadge severity={f.severity} />
                      <span className="font-mono text-[11px] font-semibold text-slate-800">
                        {f.kind}
                      </span>
                    </div>
                    {f.span && (
                      <span className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-[10px] text-slate-600">
                        L{f.span.start_line}:{f.span.start_col}
                      </span>
                    )}
                  </div>
                  {f.policy_id && (
                    <div className="mt-1 font-mono text-[11px] text-indigo-700">@{f.policy_id}</div>
                  )}
                  <p className="mt-1 text-[11px] leading-relaxed text-slate-600">{f.message}</p>
                </button>
              ))
            )}
          </div>
        </div>
      </div>

      {/* Dry-Run Replay Diff Results */}
      {dryRunResult && (
        <div className="rounded-lg border border-slate-200 bg-white p-4">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-100 pb-3">
            <div className="flex items-center gap-2 text-xs">
              <span className="font-semibold text-slate-900">Dry-Run 历史事件回放影响评估</span>
              <span
                className={`rounded border px-2 py-0.5 font-medium ${
                  dryRunResult.valid
                    ? 'border-emerald-200 bg-emerald-50 text-emerald-800'
                    : 'border-rose-200 bg-rose-50 text-rose-800'
                }`}
              >
                {dryRunResult.valid ? '语法与语义校验通过' : `校验失败 (${dryRunResult.errors.length})`}
              </span>
              <span className="text-slate-500">
                规则数: {dryRunResult.rule_count} · 稳定 @id: {dryRunResult.stable_ids ? '完整' : '缺失'}
              </span>
            </div>
            {dryRunResult.replay_diff && (
              <div className="flex items-center gap-3 font-mono text-xs">
                <span className="text-slate-600">
                  回放样本: <strong>{dryRunResult.replay_diff.evaluated_requests}</strong>
                </span>
                <span className="text-rose-700">
                  newly_denied: <strong>{dryRunResult.replay_diff.newly_denied}</strong>
                </span>
                <span className="text-amber-700">
                  newly_allowed: <strong>{dryRunResult.replay_diff.newly_allowed}</strong>
                </span>
              </div>
            )}
          </div>

          {dryRunResult.errors.length > 0 && (
            <ul className="mt-2 list-disc space-y-1 pl-5 text-xs text-rose-700">
              {dryRunResult.errors.map((e, i) => (
                <li key={i}>{e}</li>
              ))}
            </ul>
          )}

          {dryRunResult.warnings.length > 0 && (
            <ul className="mt-2 list-disc space-y-1 pl-5 text-xs text-amber-800">
              {dryRunResult.warnings.map((w, i) => (
                <li key={i}>{w}</li>
              ))}
            </ul>
          )}

          {dryRunResult.replay_diff && dryRunResult.replay_diff.samples.length > 0 && (
            <div className="mt-3 overflow-x-auto">
              <table className="min-w-full divide-y divide-slate-200 text-left text-xs">
                <thead className="bg-slate-50 text-[11px] text-slate-600">
                  <tr>
                    <th className="px-3 py-2">Offset / Agent</th>
                    <th className="px-3 py-2">Action</th>
                    <th className="px-3 py-2">旧裁决 → 新裁决</th>
                    <th className="px-3 py-2">命中规则变化 (old → new)</th>
                    <th className="px-3 py-2">请求参数摘要</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {dryRunResult.replay_diff.samples.map((s, idx) => {
                    const oldPols = s.old_policies ?? [];
                    const newPols = s.new_policies ?? s.determining_policies ?? [];
                    return (
                      <tr key={s.request_id || s.offset || idx}>
                        <td className="px-3 py-2 font-mono">
                          <div>{s.agent_id}</div>
                          <div className="text-[10px] text-slate-400">
                            {s.offset !== undefined ? `#${s.offset} · ` : ''}
                            {s.group_id}
                          </div>
                        </td>
                        <td className="px-3 py-2 font-mono">{s.action}</td>
                        <td className="px-3 py-2">
                          <div className="flex items-center gap-1.5">
                            <DecisionBadge decision={s.old_decision} />
                            <span className="text-slate-400">→</span>
                            <DecisionBadge decision={s.new_decision} />
                          </div>
                        </td>
                        <td className="px-3 py-2 font-mono text-[11px] text-slate-700">
                          [{oldPols.join(', ') || 'default'}] → [{newPols.join(', ') || 'default'}]
                        </td>
                        <td className="px-3 py-2 font-mono text-[11px] text-slate-600">
                          {JSON.stringify(s.input || {})}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}

          {dryRunResult.replay_diff && dryRunResult.replay_diff.samples.length === 0 && (
            <p className="mt-3 text-xs text-slate-500">
              当前保留窗口内的 {dryRunResult.replay_diff.evaluated_requests} 条请求裁决结果无变化。
            </p>
          )}
        </div>
      )}

      {/* 409 Conflict Diff Resolution Box */}
      {conflictDiffSource && (
        <div className="space-y-3 rounded-lg border border-rose-300 bg-rose-50/50 p-4">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2 text-xs font-semibold text-rose-900">
              <GitCompare className="h-4 w-4" />
              409 版本冲突对比：左侧为服务器最新 gen-{conflictDiffSource.serverGen}
              {conflictDiffSource.docId ? ` (${conflictDiffSource.docId})` : ''}，右侧为本地草稿
            </div>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={async () => {
                  if (conflictDiffSource.docId && isDocEditing) {
                    handleDocSourceChange(conflictDiffSource.serverSource);
                    docDirtyRef.current = false;
                  } else {
                    onDraftChange(conflictDiffSource.serverSource);
                  }
                  setConflictDiffSource(null);
                  await onPolicyUpdated();
                  if (multiDocMode === 'enabled') await loadDocuments(selectedDocId);
                }}
                className="rounded border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50"
              >
                采用服务器最新版
              </button>
              <button
                type="button"
                onClick={async () => {
                  setConflictDiffSource(null);
                  await onPolicyUpdated();
                  if (multiDocMode === 'enabled') await loadDocuments(selectedDocId);
                }}
                className="rounded bg-slate-900 px-2.5 py-1 text-xs font-medium text-white"
              >
                刷新版本号继续编辑草稿
              </button>
            </div>
          </div>
          <DogwoodDiffEditor
            original={conflictDiffSource.serverSource}
            modified={conflictDiffSource.docId && isDocEditing ? docDraftSource : draftSource}
            height="320px"
          />
        </div>
      )}

      {/* Create Policy Document Modal */}
      <Modal
        open={createOpen}
        title="新建分层策略文件 (PUT /v1/policies/documents/{doc_id})"
        onClose={() => setCreateOpen(false)}
        maxWidthClass="max-w-xl"
      >
        <form onSubmit={(e) => void handleCreateDocument(e)} className="space-y-3.5 text-xs">
          <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
            <div>
              <label className="mb-1 block font-medium text-slate-700" htmlFor="create-doc-id">
                文档 ID (doc_id)
              </label>
              <input
                id="create-doc-id"
                type="text"
                required
                value={createId}
                onChange={(e) => setCreateId(e.target.value)}
                placeholder="例如：role-analyst 或 workspace-billing"
                className="w-full rounded border border-slate-300 px-2.5 py-1.5 font-mono text-xs"
              />
            </div>
            <div>
              <label className="mb-1 block font-medium text-slate-700" htmlFor="create-doc-layer">
                策略分层 (layer)
              </label>
              <select
                id="create-doc-layer"
                value={createLayer}
                onChange={(e) => setCreateLayer(e.target.value as PolicyLayer)}
                className="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 text-xs"
              >
                {POLICY_LAYER_LIST.map((layer) => (
                  <option key={layer} value={layer}>
                    {POLICY_LAYER_META[layer].label}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label className="mb-1 block font-medium text-slate-700" htmlFor="create-doc-priority">
                编译优先级 (priority，升序)
              </label>
              <input
                id="create-doc-priority"
                type="number"
                value={createPriority}
                onChange={(e) => setCreatePriority(e.target.value)}
                className="w-full rounded border border-slate-300 px-2.5 py-1.5 font-mono text-xs"
              />
            </div>
            <div>
              <label className="mb-1 block font-medium text-slate-700" htmlFor="create-doc-desc">
                用途说明 (description)
              </label>
              <input
                id="create-doc-desc"
                type="text"
                value={createDescription}
                onChange={(e) => setCreateDescription(e.target.value)}
                placeholder="简要说明该文档覆盖的治理目标"
                className="w-full rounded border border-slate-300 px-2.5 py-1.5 text-xs"
              />
            </div>
          </div>

          <div className="space-y-1.5 rounded border border-slate-200 bg-slate-50/70 p-2.5">
            <div className="flex flex-wrap items-center justify-between gap-1 text-[11px]">
              <span className="font-semibold text-slate-700">关联对象（可选治理元数据）</span>
              <span className="text-[10px] text-slate-500">
                仅用于分类索引与漂移检查，授权由 .dw 规则正文执行
              </span>
            </div>
            <div className="grid grid-cols-1 gap-2.5 md:grid-cols-3">
              <div>
                <label className="mb-1 block text-[11px] text-slate-600">关联角色 (roles)</label>
                <input
                  type="text"
                  value={createRolesText}
                  onChange={(e) => setCreateRolesText(e.target.value)}
                  placeholder="coder, reviewer"
                  className="w-full rounded border border-slate-300 bg-white px-2 py-1 font-mono text-[11px]"
                />
              </div>
              <div>
                <label className="mb-1 block text-[11px] text-slate-600">关联工作区 (workspaces)</label>
                <input
                  type="text"
                  value={createWorkspacesText}
                  onChange={(e) => setCreateWorkspacesText(e.target.value)}
                  placeholder="pay-service"
                  className="w-full rounded border border-slate-300 bg-white px-2 py-1 font-mono text-[11px]"
                />
              </div>
              <div>
                <label className="mb-1 block text-[11px] text-slate-600">关联资源 (resource_tags)</label>
                <input
                  type="text"
                  value={createResTagsText}
                  onChange={(e) => setCreateResTagsText(e.target.value)}
                  placeholder="res:migrations"
                  className="w-full rounded border border-slate-300 bg-white px-2 py-1 font-mono text-[11px]"
                />
              </div>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-4 rounded border border-slate-200 bg-slate-50 px-3 py-2">
            <label className="inline-flex items-center gap-1.5 text-slate-700">
              <input
                type="checkbox"
                checked={createEnabled}
                onChange={(e) => setCreateEnabled(e.target.checked)}
              />
              创建后立即启用
            </label>
            <label className="inline-flex items-center gap-1.5 text-slate-700">
              <input
                type="checkbox"
                checked={createUseStarter}
                onChange={(e) => setCreateUseStarter(e.target.checked)}
              />
              使用对应分层起始规则模板
            </label>
          </div>

          {!createUseStarter && (
            <div>
              <label className="mb-1 block font-medium text-slate-700" htmlFor="create-doc-source">
                自定义初始 .dw 策略源码
              </label>
              <textarea
                id="create-doc-source"
                rows={6}
                value={createCustomSource}
                onChange={(e) => setCreateCustomSource(e.target.value)}
                placeholder='@id("custom_rule")\nforbid (principal, action == Box::Action::"fs:delete", resource);'
                className="w-full rounded border border-slate-300 p-2 font-mono text-xs"
              />
            </div>
          )}

          {createError && (
            <div className="rounded border border-rose-200 bg-rose-50 px-3 py-2 text-rose-800">
              {createError}
            </div>
          )}

          <div className="flex justify-end gap-2 pt-2">
            <button
              type="button"
              onClick={() => setCreateOpen(false)}
              className="rounded border border-slate-300 px-3 py-1.5 text-xs font-medium text-slate-700"
            >
              取消
            </button>
            <button
              type="submit"
              disabled={creatingDoc}
              className="rounded bg-slate-900 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-slate-800 disabled:opacity-50"
            >
              {creatingDoc ? '创建中...' : '创建策略文档'}
            </button>
          </div>
        </form>
      </Modal>

      {/* Delete Policy Document Confirmation Modal */}
      <Modal
        open={Boolean(deleteTargetDoc)}
        title={`确认删除策略文档：${deleteTargetDoc?.id ?? ''}`}
        onClose={() => setDeleteTargetDoc(null)}
      >
        {deleteTargetDoc && (
          <div className="space-y-3.5 text-xs text-slate-700">
            <p>
              删除后将调用{' '}
              <code className="rounded bg-slate-100 px-1 font-mono">
                DELETE /v1/policies/documents/{deleteTargetDoc.id}
              </code>
              ，重新编译生效策略集并生成新的 Policy Generation（可通过版本历史回滚恢复）。
            </p>
            <div className="flex flex-wrap items-center gap-2 rounded border border-slate-200 bg-slate-50 px-3 py-2 font-mono text-[11px]">
              <span
                className={`rounded border px-1.5 py-0.5 ${POLICY_LAYER_META[deleteTargetDoc.layer].badgeClass}`}
              >
                {POLICY_LAYER_META[deleteTargetDoc.layer].shortLabel}
              </span>
              <span>priority={deleteTargetDoc.priority}</span>
              <span>{deleteTargetDoc.rule_count} 条规则</span>
            </div>
            <div>
              <label className="mb-1 block font-medium text-slate-700">删除原因说明 (comment)</label>
              <input
                type="text"
                value={deleteComment}
                onChange={(e) => setDeleteComment(e.target.value)}
                placeholder="例如：清理已下线工作区策略"
                className="w-full rounded border border-slate-300 px-2.5 py-1.5 text-xs"
              />
            </div>
            <div className="flex justify-end gap-2 pt-2">
              <button
                type="button"
                onClick={() => setDeleteTargetDoc(null)}
                className="rounded border border-slate-300 px-3 py-1.5 text-xs font-medium text-slate-700"
              >
                取消
              </button>
              <button
                type="button"
                disabled={deletingDoc}
                onClick={() => void handleDeleteDocument()}
                className="rounded bg-rose-600 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-rose-700 disabled:opacity-50"
              >
                {deletingDoc ? '删除中...' : '确认删除'}
              </button>
            </div>
          </div>
        )}
      </Modal>

      {/* Publish Confirmation Modal */}
      <Modal
        open={publishOpen}
        title={
          isDocEditing && selectedDocId
            ? `保存策略文档并热下发 (PUT /v1/policies/documents/${selectedDocId})`
            : '原子热下发策略 (PUT /v1/policies)'
        }
        onClose={() => setPublishOpen(false)}
      >
        <div className="space-y-3.5 text-xs">
          <div className="rounded border border-slate-200 bg-slate-50 p-3 font-mono text-[11px] text-slate-700">
            expected_generation: {effectiveGeneration ?? '未指定'}
            {isDocEditing && selectedDocId && (
              <span className="ml-3 text-indigo-700">
                doc: {selectedDocId} ({docDraftLayer}, P{docDraftPriority})
              </span>
            )}
          </div>

          {!analysisFresh && isDirty && (
            <div className="rounded-lg border border-amber-300 bg-amber-50 p-3 text-amber-950">
              <div className="flex items-center gap-1.5 font-semibold">
                <AlertTriangle className="h-4 w-4 shrink-0 text-amber-700" />
                提示：当前草稿尚未通过最新一次静态风险检查
              </div>
              <p className="mt-1 text-[11px]">
                建议在发布前先执行“静态风险检查”以核验 6 类缺陷与 LiveUpdate 无扩权门禁。
              </p>
            </div>
          )}

          {requiresStrongConfirm && (
            <div className="space-y-2 rounded-lg border border-rose-300 bg-rose-50 p-3 text-rose-900">
              <div className="flex items-center gap-1.5 font-semibold">
                <AlertTriangle className="h-4 w-4 shrink-0 text-rose-600" />
                高危风控门禁拦截：检测到未修复风险
              </div>
              <ul className="list-disc space-y-0.5 pl-4 text-[11px]">
                {blockingFindings.length > 0 && (
                  <li>存在 {blockingFindings.length} 条 Medium/High 阻断性静态缺陷。</li>
                )}
                {validateFailed && blockingFindings.length === 0 && (
                  <li>静态校验返回 clean=false，未通过门禁。</li>
                )}
                {comparisonFailed && (
                  <li>
                    无扩权门禁结论未通过
                    {aggregatedVerdict && (
                      <>
                        （全环境最严口径：
                        <code className="ml-1 font-mono font-semibold">{aggregatedVerdict}</code>）
                      </>
                    )}
                    。
                  </li>
                )}
                {perimeterFailed && (
                  <li>
                    周界门禁（{boundAnalysis?.perimeterPreset || perimeterPreset}）未通过（
                    <code className="font-mono font-semibold">gate_passed=false</code>）。
                  </li>
                )}
              </ul>
              <div>
                <label className="mb-1 block text-[11px] font-medium">
                  如确需强制热下发，请输入 <code className="font-bold">CONFIRM</code>：
                </label>
                <input
                  type="text"
                  value={forceConfirmText}
                  onChange={(e) => setForceConfirmText(e.target.value)}
                  placeholder="CONFIRM"
                  className="w-full rounded border border-rose-300 bg-white px-2.5 py-1.5 font-mono text-xs"
                />
              </div>
            </div>
          )}

          <div>
            <label className="mb-1 block font-medium text-slate-700">发布人 (author)</label>
            <input
              type="text"
              value={publishAuthor}
              onChange={(e) => setPublishAuthor(e.target.value)}
              className="w-full rounded border border-slate-300 px-2.5 py-1.5 text-xs"
            />
          </div>
          <div>
            <label className="mb-1 block font-medium text-slate-700">变更说明 (comment)</label>
            <input
              type="text"
              value={publishComment}
              onChange={(e) => setPublishComment(e.target.value)}
              placeholder="例如：限制多跳委托深度并收紧敏感目录读取"
              className="w-full rounded border border-slate-300 px-2.5 py-1.5 text-xs"
            />
          </div>

          <div className="flex justify-end gap-2 pt-2">
            <button
              type="button"
              onClick={() => setPublishOpen(false)}
              className="rounded border border-slate-300 px-3 py-1.5 text-xs font-medium text-slate-700"
            >
              取消
            </button>
            <button
              type="button"
              disabled={
                publishing ||
                (requiresStrongConfirm && forceConfirmText.trim().toUpperCase() !== 'CONFIRM')
              }
              onClick={() => void handlePublish()}
              className="rounded bg-slate-900 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-slate-800 disabled:cursor-not-allowed disabled:opacity-45"
            >
              {publishing ? '下发中...' : '确认热下发'}
            </button>
          </div>
        </div>
      </Modal>

      {/* Explain Drawer */}
      <Drawer
        open={explainOpen}
        title="策略自然语言解读 (POST /v1/analyzer/explain)"
        subtitle="基于 dogwood_language::informalize 逐条输出规则含义"
        onClose={() => setExplainOpen(false)}
      >
        {explaining ? (
          <div className="py-10 text-center text-xs text-slate-500">正在解析规则...</div>
        ) : explainRules.length === 0 ? (
          <div className="py-10 text-center text-xs text-slate-500">暂无规则解读结果</div>
        ) : (
          <div className="space-y-3">
            {explainRules.map((item, idx) => (
              <div
                key={`${item.policy_id}-${idx}`}
                className="rounded-lg border border-slate-200 p-3.5"
              >
                <div className="font-mono text-xs font-semibold text-indigo-700">
                  @id(&quot;{item.policy_id}&quot;)
                </div>
                <p className="mt-1.5 text-xs leading-relaxed text-slate-700">{item.explanation}</p>
              </div>
            ))}
          </div>
        )}
      </Drawer>

      {/* Policy History & Monaco Diff Rollback Drawer */}
      <Drawer
        open={historyOpen}
        title="策略版本历史与回滚"
        subtitle="GET /v1/policies/history* · POST /v1/policies/rollback"
        widthClass="max-w-4xl"
        onClose={() => setHistoryOpen(false)}
      >
        <div className="space-y-4">
          <div className="rounded-lg border border-amber-300 bg-amber-50 px-3.5 py-2.5 text-xs text-amber-950">
            <strong>回滚边界说明：</strong>
            回滚仅恢复历史版本的策略与注册表配置，绝不擦除已发生的主体/对象污点、已消费的一次性审批单 nonce、已吊销密钥与已扣减通道比特预算。
          </div>
          <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
            {historyList.map((h) => (
              <div
                key={h.generation}
                className="flex items-start justify-between rounded-lg border border-slate-200 p-3 text-xs"
              >
                <div className="space-y-0.5">
                  <div className="flex items-center gap-2">
                    <span className="font-mono font-semibold text-slate-900">gen-{h.generation}</span>
                    {livePolicy?.generation === h.generation && (
                      <span className="rounded bg-emerald-100 px-1.5 py-0.5 text-[10px] font-medium text-emerald-800">
                        现役
                      </span>
                    )}
                    <span className="font-mono text-[11px] text-slate-400">
                      {shortHash(h.model_hash || h.policy_hash)}
                    </span>
                  </div>
                  <div className="text-slate-700">{h.comment || '无说明'}</div>
                  <div className="text-[11px] text-slate-400">
                    {h.author || '-'} · {formatNsTime(h.created_at_ns)}
                  </div>
                </div>
                {livePolicy?.generation !== h.generation && (
                  <button
                    type="button"
                    disabled={rollingBack}
                    onClick={() => void handleRollback(h.generation)}
                    className="inline-flex items-center gap-1 rounded border border-amber-300 bg-amber-50 px-2.5 py-1 text-[11px] font-medium text-amber-900 hover:bg-amber-100"
                  >
                    <RotateCcw className="h-3 w-3" />
                    回滚到此版
                  </button>
                )}
              </div>
            ))}
          </div>

          {historyList.length > 0 && (
            <div className="space-y-2">
              <div className="flex flex-wrap items-center gap-3 text-xs">
                <span className="font-semibold text-slate-800">Monaco 源码对比：</span>
                <select
                  aria-label="左侧版本"
                  value={leftGen ?? ''}
                  onChange={(e) => setLeftGen(Number(e.target.value))}
                  className="rounded border border-slate-300 px-2 py-1 font-mono text-xs"
                >
                  {historyList.map((h) => (
                    <option key={h.generation} value={h.generation}>
                      gen-{h.generation}
                    </option>
                  ))}
                </select>
                <span className="text-slate-400">vs</span>
                <select
                  aria-label="右侧版本"
                  value={rightGen ?? ''}
                  onChange={(e) => setRightGen(Number(e.target.value))}
                  className="rounded border border-slate-300 px-2 py-1 font-mono text-xs"
                >
                  {historyList.map((h) => (
                    <option key={h.generation} value={h.generation}>
                      gen-{h.generation}
                    </option>
                  ))}
                </select>
              </div>
              <DogwoodDiffEditor
                original={leftDetail?.source || ''}
                modified={rightDetail?.source || ''}
                height="400px"
              />
            </div>
          )}
        </div>
      </Drawer>
      {/* Unsaved-edits Confirmation Modal */}
      <Modal
        open={Boolean(pendingSwitchDocId)}
        title="存在未保存的文档修改"
        onClose={() => setPendingSwitchDocId(null)}
      >
        <div className="space-y-4 text-xs text-slate-700">
          <p>
            当前策略文档{' '}
            <code className="rounded bg-slate-100 px-1 font-mono">{selectedDocId ?? ''}</code>{' '}
            存在尚未保存的本地修改。切换到{' '}
            <code className="rounded bg-slate-100 px-1 font-mono">{pendingSwitchDocId ?? ''}</code>{' '}
            将丢弃这些未保存内容，确定继续切换吗？
          </p>
          <div className="flex justify-end gap-2 pt-1">
            <button
              type="button"
              onClick={() => setPendingSwitchDocId(null)}
              className="rounded border border-slate-300 px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
            >
              继续编辑
            </button>
            <button
              type="button"
              onClick={() => {
                const targetId = pendingSwitchDocId;
                setPendingSwitchDocId(null);
                if (targetId) {
                  void performSelectDocument(targetId);
                }
              }}
              className="rounded bg-amber-600 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-amber-700"
            >
              丢弃修改并切换
            </button>
          </div>
        </div>
      </Modal>
    </div>
  );
}
