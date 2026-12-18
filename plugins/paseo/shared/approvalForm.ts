import type { DecisionAuditRecord } from "./contracts";

export interface ApprovalPrefill {
  readonly action: "taint:declassify" | "taint:endorse";
  readonly objectId: string;
  readonly contentSha256: string;
  readonly workspaceId: string;
  readonly objectVersion: string;
  readonly confLabelsText: string;
  readonly integLabelsText: string;
  readonly requester: string;
}

export interface ApprovalDraftState extends ApprovalPrefill {
  readonly sourceAuditId: number | null;
  readonly ttlSecsText: string;
}

export interface ApprovalSubmitReadiness {
  readonly canSubmit: boolean;
  readonly reason?: string;
}

export interface ApprovalFormRawInput {
  readonly objectId: string;
  readonly contentSha256: string;
  readonly ttlSecsText: string;
  readonly objectVersionText: string;
  readonly requester: string;
  readonly workspaceId: string;
  readonly action: "taint:declassify" | "taint:endorse";
  readonly confLabelsText: string;
  readonly integLabelsText: string;
}

export interface ValidatedApprovalPayload {
  readonly objectId: string;
  readonly contentSha256: string;
  readonly toLabel: {
    readonly conf: string[];
    readonly integ: string[];
  };
  readonly ttlSecs: number;
  readonly requester: string;
  readonly action: "taint:declassify" | "taint:endorse";
  readonly workspaceId?: string;
  readonly objectVersion?: number;
}

function parseCommaList(raw: string): string[] {
  return raw
    .split(",")
    .map((item) => item.trim())
    .filter((item) => item.length > 0);
}

export function extractObjectIdHint(record: DecisionAuditRecord): string {
  const input = record.input;
  for (const key of ["object_id", "path", "file", "uri", "url", "target"]) {
    const val = input[key];
    if (typeof val === "string" && val.trim().length > 0) {
      return val.trim();
    }
  }
  return "";
}

/**
 * Prefills the Release Approval form from a denied audit record so `requester` always
 * binds to the producing/requesting Agent ID (`record.agent_id`), matching server-side
 * `verify_approval` (`payload.requester == req.requester`).
 */
export function buildApprovalPrefillFromAuditRecord(
  record: DecisionAuditRecord,
  fallbackAgentId?: string | null,
): ApprovalPrefill {
  const recordConf = record.taints?.conf ?? [];
  const recordInteg = record.taints?.integ ?? [];
  const isEndorseOnly = recordConf.length === 0 && recordInteg.length > 0;
  const input = record.input;
  const contentSha256 =
    typeof input.content_sha256 === "string"
      ? input.content_sha256.trim()
      : typeof input.file_content_sha256 === "string"
        ? input.file_content_sha256.trim()
        : "";
  const objectVersion =
    typeof input.object_version === "number" && Number.isInteger(input.object_version)
      ? String(input.object_version)
      : "";
  const requester = record.agent_id.trim() || (fallbackAgentId?.trim() ?? "");

  return {
    action: isEndorseOnly ? "taint:endorse" : "taint:declassify",
    objectId: extractObjectIdHint(record),
    contentSha256,
    workspaceId: record.group_id.trim(),
    objectVersion,
    confLabelsText: "",
    integLabelsText: isEndorseOnly ? "" : recordInteg.join(", "),
    requester,
  };
}

/**
 * Replaces the complete approval draft state from a newly selected audit record,
 * unconditionally overwriting every binding field (including empty strings) so
 * stale digest, version, objectId, workspaceId, or requester values from a prior
 * row can never survive across row switches.
 */
export function applyAuditRecordToApprovalDraft(
  record: DecisionAuditRecord,
  fallbackAgentId?: string | null,
  ttlSecsText = "300",
): ApprovalDraftState {
  const prefill = buildApprovalPrefillFromAuditRecord(record, fallbackAgentId);
  return {
    sourceAuditId: record.audit_id,
    action: prefill.action,
    objectId: prefill.objectId,
    contentSha256: prefill.contentSha256,
    workspaceId: prefill.workspaceId,
    objectVersion: prefill.objectVersion,
    confLabelsText: prefill.confLabelsText,
    integLabelsText: prefill.integLabelsText,
    requester: prefill.requester,
    ttlSecsText,
  };
}

/**
 * Checks whether the current approval draft is complete and consistent with the
 * currently selected audit record (if any) before enabling submission.
 */
export function canSubmitApprovalDraft(
  input: ApprovalFormRawInput,
  selectedRecord?: DecisionAuditRecord | null,
  fallbackAgentId?: string | null,
): ApprovalSubmitReadiness {
  let validated: ValidatedApprovalPayload;
  try {
    validated = validateApprovalFormInput(input);
  } catch (err) {
    return {
      canSubmit: false,
      reason: err instanceof Error ? err.message : String(err),
    };
  }

  if (selectedRecord) {
    const expected = buildApprovalPrefillFromAuditRecord(selectedRecord, fallbackAgentId);
    if (expected.requester && validated.requester !== expected.requester) {
      return {
        canSubmit: false,
        reason: `申请主体 requester 须与当前选中审计记录的主体 (${expected.requester}) 一致`,
      };
    }
    if (expected.objectId && validated.objectId !== expected.objectId) {
      return {
        canSubmit: false,
        reason: `目标对象 objectId 须与当前选中审计记录 (${expected.objectId}) 一致`,
      };
    }
    if (expected.contentSha256 && validated.contentSha256 !== expected.contentSha256) {
      return {
        canSubmit: false,
        reason: "内容摘要 contentSha256 与当前选中审计记录不一致",
      };
    }
    if (
      expected.objectVersion &&
      String(validated.objectVersion ?? "") !== expected.objectVersion
    ) {
      return {
        canSubmit: false,
        reason: `对象版本 objectVersion 须与当前选中审计记录 (v${expected.objectVersion}) 一致`,
      };
    }
    if (expected.workspaceId && (validated.workspaceId ?? "") !== expected.workspaceId) {
      return {
        canSubmit: false,
        reason: `工作区 workspaceId 须与当前选中审计记录 (${expected.workspaceId}) 一致`,
      };
    }
  }

  return { canSubmit: true };
}

export function validateApprovalFormInput(input: ApprovalFormRawInput): ValidatedApprovalPayload {
  const trimmedObj = input.objectId.trim();
  const trimmedHash = input.contentSha256.trim();
  const trimmedRequester = input.requester.trim();

  if (!trimmedObj) {
    throw new Error("请填写 objectId（目标对象路径或标识）");
  }
  if (!trimmedHash) {
    throw new Error("请填写 contentSha256（内容 SHA-256 摘要）");
  }
  if (!trimmedRequester) {
    throw new Error("请填写申请主体 Agent ID (requester)，须与兑换该审批单的 Agent ID 一致");
  }

  const trimmedTtl = input.ttlSecsText.trim();
  if (!/^\d+$/.test(trimmedTtl)) {
    throw new Error("有效期 TTL 需为 10 到 86400 之间的纯整数秒");
  }
  const parsedTtl = Number(trimmedTtl);
  if (!Number.isSafeInteger(parsedTtl) || parsedTtl < 10 || parsedTtl > 86400) {
    throw new Error("有效期 TTL 需为 10 到 86400 之间的纯整数秒");
  }

  const trimmedVersion = input.objectVersionText.trim();
  let parsedVersion: number | undefined;
  if (trimmedVersion.length > 0) {
    if (!/^\d+$/.test(trimmedVersion)) {
      throw new Error("对象版本 objectVersion 需为非负整数");
    }
    parsedVersion = Number(trimmedVersion);
  }

  return {
    objectId: trimmedObj,
    contentSha256: trimmedHash,
    toLabel: {
      conf: parseCommaList(input.confLabelsText),
      integ: parseCommaList(input.integLabelsText),
    },
    ttlSecs: parsedTtl,
    requester: trimmedRequester,
    action: input.action,
    workspaceId: input.workspaceId.trim() || undefined,
    objectVersion: parsedVersion,
  };
}
