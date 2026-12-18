import { describe, expect, it, vi } from "vitest";
import {
  applyAuditRecordToApprovalDraft,
  buildApprovalPrefillFromAuditRecord,
  canSubmitApprovalDraft,
  validateApprovalFormInput,
} from "../../shared/approvalForm";
import {
  type AgentAsset,
  type DboxHealth,
  type DecisionAuditRecord,
  issueApprovalResponseSchema,
} from "../../shared/contracts";
import {
  buildAgentListKey,
  describeAgentWideActionScope,
  getHealthErrorMessage,
  isAgentRowSelected,
  isHealthStorageError,
  isHealthUnhealthy,
  resolveComposerPillPresentation,
  resolveFocusedWorkspaceAgent,
} from "../../shared/pillState";
import { buildConsoleDeepLink } from "../../shared/identity";
import { createGrimselClient } from "../grimselClient";
import { deriveProtectionState } from "../rpc";

function makeOnlineAgent(overrides: Partial<AgentAsset> = {}): AgentAsset {
  return {
    agent_id: "paseo-grimsel-claude-ag-1",
    group_id: "paseo-ws-ws-1",
    workspace_id: "paseo-ws-ws-1",
    instance_id: "inst-a",
    mode: "grimsel-box",
    status: "online",
    last_seen_ns: Date.now() * 1_000_000,
    policy_generation: 5,
    taints: { conf: [], integ: [] },
    risk: 0,
    quarantined: false,
    deny_count: 0,
    ...overrides,
  };
}

describe("Paseo health storage_error handling, approval requester prefill & ergonomic contracts", () => {
  it("treats HTTP 503 { status: 'storage_error', poisoned: false } as degraded/unhealthy, never protected", async () => {
    const fetchMock = vi.fn(async () => {
      return new Response(
        JSON.stringify({
          status: "storage_error",
          generation: 5,
          policy_hash: "sha256:abc",
          retained_events: 10,
          retention_secs: 3600,
          poisoned: false,
        }),
        { status: 503, headers: { "Content-Type": "application/json" } },
      );
    });

    const client = createGrimselClient({
      baseUrl: "http://127.0.0.1:8080",
      token: "adm",
      fetchImpl: fetchMock as unknown as typeof fetch,
    });

    const health = await client.health();
    expect(health.status).toBe("storage_error");
    expect(health.poisoned).toBe(false);
    expect(health.storage_error).toContain("storage_error");
    expect(isHealthStorageError(health)).toBe(true);
    expect(isHealthUnhealthy(health)).toBe(true);
    expect(getHealthErrorMessage(health)).toContain("storage_error");

    // Even if raw health lacks storage_error field, helpers & deriveProtectionState still treat status !== 'ok' as unhealthy
    const rawWireHealth: DboxHealth = {
      status: "storage_error",
      generation: 5,
      policy_hash: "sha256:abc",
      retained_events: 10,
      retention_secs: 3600,
      poisoned: false,
      storage_error: null,
    };
    expect(isHealthStorageError(rawWireHealth)).toBe(true);
    expect(isHealthUnhealthy(rawWireHealth)).toBe(true);

    const protection = deriveProtectionState({
      isManagedProvider: true,
      hasTrackedToken: true,
      reachable: true,
      controlPlaneError: null,
      health: rawWireHealth,
      agent: makeOnlineAgent(),
      launchError: null,
    });
    expect(protection.state).toBe("degraded");
    expect(protection.reason).toContain("storage_error");

    // Any arbitrary non-'ok' status also fails closed to degraded
    const customDegradedHealth: DboxHealth = {
      ...rawWireHealth,
      status: "degraded_mode",
    };
    expect(isHealthUnhealthy(customDegradedHealth)).toBe(true);
    const customProtection = deriveProtectionState({
      isManagedProvider: true,
      hasTrackedToken: true,
      reachable: true,
      controlPlaneError: null,
      health: customDegradedHealth,
      agent: makeOnlineAgent(),
      launchError: null,
    });
    expect(customProtection.state).toBe("degraded");

    // Composer pill renders degraded storage warning, NEVER protected
    const pill = resolveComposerPillPresentation({
      provider: "grimsel-claude",
      isLoading: false,
      isError: false,
      overview: {
        reachable: true,
        error: null,
        protectionState: protection.state,
        protectionReason: protection.reason,
        launchError: null,
        health: rawWireHealth,
        agent: makeOnlineAgent(),
      },
    });
    expect(pill?.label).toContain("降级");
    expect(pill?.label).toContain("存储异常");
  });

  it("prefills Release Approval requester with denied audit record.agent_id and validates non-empty requester", () => {
    const deniedRecord: DecisionAuditRecord = {
      audit_id: 42,
      ts_ns: 1_750_000_000_000_000_000,
      request_id: "req-42",
      group_id: "paseo-ws-ws-1",
      agent_id: "paseo-grimsel-claude-ag-42",
      action: "http:request",
      input: {
        path: "path:/workspace/outbox/report.md",
        content_sha256: "a".repeat(64),
        object_version: 3,
      },
      decision: "deny",
      determining_policies: ["global_ifc_conf_egress_guard"],
      errors: [],
      generation: 7,
      policy_hash: "sha256:pol7",
      taints: {
        conf: ["secret:env:prod"],
        integ: ["untrusted:web"],
        risk: 0,
      },
    };

    const prefill = buildApprovalPrefillFromAuditRecord(deniedRecord);
    expect(prefill.requester).toBe("paseo-grimsel-claude-ag-42");
    expect(prefill.requester).not.toBe("paseo-operator");
    expect(prefill.objectId).toBe("path:/workspace/outbox/report.md");
    expect(prefill.contentSha256).toBe("a".repeat(64));
    expect(prefill.workspaceId).toBe("paseo-ws-ws-1");
    expect(prefill.objectVersion).toBe("3");
    expect(prefill.action).toBe("taint:declassify");

    // Empty requester MUST fail validation
    expect(() =>
      validateApprovalFormInput({
        objectId: prefill.objectId,
        contentSha256: prefill.contentSha256,
        ttlSecsText: "300",
        objectVersionText: prefill.objectVersion,
        requester: "   ",
        workspaceId: prefill.workspaceId,
        action: prefill.action,
        confLabelsText: "",
        integLabelsText: "",
      }),
    ).toThrow(/requester/);

    // Valid requester passes validation
    const validated = validateApprovalFormInput({
      objectId: prefill.objectId,
      contentSha256: prefill.contentSha256,
      ttlSecsText: "300",
      objectVersionText: prefill.objectVersion,
      requester: prefill.requester,
      workspaceId: prefill.workspaceId,
      action: prefill.action,
      confLabelsText: "",
      integLabelsText: "untrusted:web",
    });
    expect(validated.requester).toBe("paseo-grimsel-claude-ag-42");
    expect(validated.objectVersion).toBe(3);
  });

  it("makes release_approval primary in Zod schema, keys agents uniquely by workspace/instance, and builds distinct deep links", () => {
    const parsedPrimary = issueApprovalResponseSchema.safeParse({
      release_approval: "ra_primary_only",
      nonce: "n1",
      expires_at_ns: 123456,
    });
    expect(parsedPrimary.success).toBe(true);

    const k1 = buildAgentListKey(
      makeOnlineAgent({ agent_id: "shared-agent", workspace_id: "ws-a", instance_id: "i1" }),
    );
    const k2 = buildAgentListKey(
      makeOnlineAgent({ agent_id: "shared-agent", workspace_id: "ws-b", instance_id: "i1" }),
    );
    const k3 = buildAgentListKey(
      makeOnlineAgent({ agent_id: "shared-agent", workspace_id: "ws-a", instance_id: "i2" }),
    );
    expect(k1).toBe("shared-agent@ws-a:i1");
    expect(new Set([k1, k2, k3]).size).toBe(3);

    const policyLink = buildConsoleDeepLink("http://127.0.0.1:8000", {
      panel: "panel1",
      tab: "policy",
    });
    const analyzerLink = buildConsoleDeepLink("http://127.0.0.1:8000", {
      panel: "panel2",
      tab: "exposure",
    });
    expect(policyLink).toBe("http://127.0.0.1:8000/?panel=panel1&tab=policy");
    expect(analyzerLink).toBe("http://127.0.0.1:8000/?panel=panel2&tab=exposure");
    expect(policyLink).not.toBe(analyzerLink);
  });

  it("replaces complete approval draft (including empty digest & version) on A-to-B audit row switch and disables submit until required fields match B", () => {
    const rowA: DecisionAuditRecord = {
      audit_id: 101,
      ts_ns: 1_750_000_000_000_000_000,
      request_id: "req-a",
      group_id: "ws-alpha",
      agent_id: "paseo-grimsel-claude-ag-a",
      action: "http:request",
      input: {
        path: "path:/workspace/outbox/report-a.md",
        content_sha256: "a".repeat(64),
        object_version: 1,
      },
      decision: "deny",
      determining_policies: ["global_ifc_conf_egress_guard"],
      errors: [],
      generation: 9,
      policy_hash: "sha256:pol9",
      taints: { conf: ["secret:env:prod"], integ: [], risk: 0 },
    };

    const rowB: DecisionAuditRecord = {
      audit_id: 102,
      ts_ns: 1_750_000_001_000_000_000,
      request_id: "req-b",
      group_id: "ws-beta",
      agent_id: "paseo-grimsel-codex-ag-b",
      action: "fs:write",
      input: {
        path: "path:/workspace/outbox/report-b.md",
        // Deliberately omits content_sha256 and object_version
      },
      decision: "deny",
      determining_policies: ["global_ifc_conf_egress_guard"],
      errors: [],
      generation: 9,
      policy_hash: "sha256:pol9",
      taints: { conf: ["secret:env:prod"], integ: [], risk: 0 },
    };

    // Select row A -> complete draft ready to submit
    const draftA = applyAuditRecordToApprovalDraft(rowA);
    expect(draftA.sourceAuditId).toBe(101);
    expect(draftA.objectId).toBe("path:/workspace/outbox/report-a.md");
    expect(draftA.contentSha256).toBe("a".repeat(64));
    expect(draftA.objectVersion).toBe("1");
    expect(draftA.workspaceId).toBe("ws-alpha");
    expect(draftA.requester).toBe("paseo-grimsel-claude-ag-a");
    expect(
      canSubmitApprovalDraft(
        { ...draftA, objectVersionText: draftA.objectVersion },
        rowA,
      ).canSubmit,
    ).toBe(true);

    // Switch from A -> B -> MUST replace ALL fields including empty digest & version (zero stale retention!)
    const draftB = applyAuditRecordToApprovalDraft(rowB);
    expect(draftB.sourceAuditId).toBe(102);
    expect(draftB.objectId).toBe("path:/workspace/outbox/report-b.md");
    expect(draftB.contentSha256).toBe("");
    expect(draftB.objectVersion).toBe("");
    expect(draftB.workspaceId).toBe("ws-beta");
    expect(draftB.requester).toBe("paseo-grimsel-codex-ag-b");

    // Submission MUST stay disabled while B lacks required contentSha256
    const blockedB = canSubmitApprovalDraft(
      { ...draftB, objectVersionText: draftB.objectVersion },
      rowB,
    );
    expect(blockedB.canSubmit).toBe(false);
    expect(blockedB.reason).toContain("contentSha256");

    // Mismatched requester against selected record B MUST stay disabled even with digest filled
    const mismatchedRequester = canSubmitApprovalDraft(
      {
        ...draftB,
        contentSha256: "b".repeat(64),
        objectVersionText: "",
        requester: rowA.agent_id,
      },
      rowB,
    );
    expect(mismatchedRequester.canSubmit).toBe(false);

    // Once digest is supplied and all fields match B -> submission enabled
    const readyB = canSubmitApprovalDraft(
      {
        ...draftB,
        contentSha256: "b".repeat(64),
        objectVersionText: "",
      },
      rowB,
    );
    expect(readyB.canSubmit).toBe(true);
  });

  it("selects and highlights two simultaneous instances sharing the same agent_id independently and reports agent-wide action scope", () => {
    const inst1 = makeOnlineAgent({
      agent_id: "paseo-grimsel-claude-shared",
      workspace_id: "paseo-ws-1",
      group_id: "paseo-ws-1",
      instance_id: "inst-alpha",
      deny_count: 1,
      risk: 0,
    });
    const inst2 = makeOnlineAgent({
      agent_id: "paseo-grimsel-claude-shared",
      workspace_id: "paseo-ws-1",
      group_id: "paseo-ws-1",
      instance_id: "inst-beta",
      deny_count: 5,
      risk: 2,
    });
    const agents = [inst1, inst2];
    const key1 = buildAgentListKey(inst1);
    const key2 = buildAgentListKey(inst2);
    expect(key1).not.toBe(key2);

    // Selecting inst2 MUST focus inst2 (NOT collapse to inst1) and highlight ONLY inst2
    const focused = resolveFocusedWorkspaceAgent({
      workspaceAgents: agents,
      selectedAgentKey: key2,
      fallbackAgent: inst1,
    });
    expect(focused?.instance_id).toBe("inst-beta");
    expect(focused?.deny_count).toBe(5);
    expect(isAgentRowSelected(inst1, focused, key2)).toBe(false);
    expect(isAgentRowSelected(inst2, focused, key2)).toBe(true);

    // Action scope explicitly communicates agent-wide impact across both concurrent instances
    const scope = describeAgentWideActionScope(focused, agents);
    expect(scope?.agentId).toBe("paseo-grimsel-claude-shared");
    expect(scope?.instanceCount).toBe(2);
    expect(scope?.scopeNotice).toContain("2 个并发实例");
  });
});
