import { defineRpc, defineSubscription } from "@getpaseo/plugin";
import { z } from "zod";

export const taintLabelSchema = z.object({
  conf: z.array(z.string()),
  integ: z.array(z.string()),
});

export const dboxHealthSchema = z.object({
  status: z.string(),
  generation: z.number(),
  policy_hash: z.string(),
  registry_hash: z.string().optional(),
  model_hash: z.string().optional(),
  retained_events: z.number(),
  retention_secs: z.number(),
  poisoned: z.boolean(),
  storage_error: z.string().nullable().optional(),
});

export const policyRuleInfoSchema = z.object({
  id: z.string(),
  revision: z.string(),
});

export const getPoliciesResponseSchema = z.object({
  source: z.string(),
  generation: z.number(),
  policy_hash: z.string(),
  rule_count: z.number(),
  stable_ids: z.boolean(),
  rules: z.array(policyRuleInfoSchema),
});

export const agentRestrictionSourceSchema = z.enum([
  "admin",
  "task_ttl",
  "delegation_risk",
]);

export const agentRestrictionSchema = z.object({
  source: agentRestrictionSourceSchema,
  reason: z.string(),
  scope: z.string().nullable().optional(),
  expires_at_ns: z.number().nullable().optional(),
});

export const agentAssetSchema = z.object({
  agent_id: z.string(),
  group_id: z.string(),
  workspace_id: z.string().optional(),
  instance_id: z.string().nullable().optional(),
  roles: z.array(z.string()).optional(),
  mode: z.string(),
  host: z.string().nullable().optional(),
  pid: z.number().nullable().optional(),
  conversation_id: z.string().nullable().optional(),
  workload: z.string().nullable().optional(),
  status: z.enum(["online", "offline"]),
  first_seen_ns: z.number().optional(),
  last_seen_ns: z.number(),
  policy_generation: z.number(),
  taints: taintLabelSchema,
  risk: z.number(),
  quarantined: z.boolean(),
  restrictions: z.array(agentRestrictionSchema).optional(),
  deny_count: z.number(),
  labels: z.record(z.string(), z.string()).optional(),
});

export const groupSummarySchema = z.object({
  group_id: z.string(),
  active_agents: z.number(),
  online_agents: z.number(),
  retained_events: z.number(),
  max_retained_events: z.number(),
  retained_bytes: z.number(),
  max_retained_bytes: z.number(),
  egress_budget_used_bytes: z.number().nullable().optional(),
  egress_budget_reserved_bytes: z.number().nullable().optional(),
  egress_budget_max_bytes: z.number().nullable().optional(),
});

export const auditDelegationInfoSchema = z.object({
  origin: z.string(),
  chain: z.array(z.string()),
  hop_count: z.number(),
  task_id: z.string(),
  in_scope: z.boolean(),
});

export const auditTaintsInfoSchema = z.object({
  conf: z.array(z.string()),
  integ: z.array(z.string()),
  conf_classes: z.array(z.string()).optional(),
  integ_classes: z.array(z.string()).optional(),
  payload_conf: z.array(z.string()).optional(),
  payload_integ: z.array(z.string()).optional(),
  payload_conf_classes: z.array(z.string()).optional(),
  payload_integ_classes: z.array(z.string()).optional(),
  risk: z.number(),
});

export const decisionAuditRecordSchema = z.object({
  audit_id: z.number(),
  ts_ns: z.number(),
  request_id: z.string(),
  group_id: z.string(),
  agent_id: z.string(),
  action: z.string(),
  input: z.record(z.string(), z.unknown()),
  decision: z.enum(["allow", "deny"]),
  determining_policies: z.array(z.string()),
  errors: z.array(z.string()),
  generation: z.number(),
  policy_hash: z.string(),
  model_hash: z.string().optional(),
  delegation: auditDelegationInfoSchema.nullable().optional(),
  taints: auditTaintsInfoSchema.nullable().optional(),
  roles: z.array(z.string()).optional(),
  resource_tags: z.array(z.string()).optional(),
});

export const auditLaggedPayloadSchema = z.object({
  skipped: z.number(),
  resync_required: z.boolean(),
  last_audit_id: z.number(),
});

export const principalTaintSummarySchema = z.object({
  agent_id: z.string(),
  task_id: z.string(),
  epoch: z.number(),
  version: z.number(),
  label: taintLabelSchema,
  quarantined: z.boolean(),
});

export const taintStateResponseSchema = z.object({
  principal_count: z.number(),
  tainted_principal_count: z.number(),
  object_count: z.number(),
  taint_spread: z.number(),
  alerts: z.array(z.string()),
  principals: z.array(principalTaintSummarySchema),
});

export const quarantineResponseSchema = z.object({
  agent_id: z.string(),
  quarantined: z.boolean(),
  risk: z.number(),
  reason: z.string().nullable().optional(),
});

export const resetRiskResponseSchema = z.object({
  agent_id: z.string(),
  previous_risk: z.number(),
  risk: z.number(),
  quarantined: z.boolean(),
  reset: z.boolean().optional(),
});

export const closeTaskResponseSchema = z.object({
  task_id: z.string(),
  closed: z.boolean(),
});

export const issueApprovalResponseSchema = z.object({
  release_approval: z.string(),
  approval_token: z.string().optional(),
  nonce: z.string(),
  expires_at_ns: z.number(),
  action: z.string().nullable().optional(),
  workspace_id: z.string().nullable().optional(),
  object_version: z.number().nullable().optional(),
});

export const protectionStateSchema = z.enum([
  "unmanaged",
  "starting",
  "protected",
  "degraded",
  "quarantined",
  "failed",
]);

export const managedProviderStatusSchema = z.object({
  id: z.string(),
  label: z.string(),
  command: z.array(z.string()),
  available: z.boolean(),
  diagnostic: z.string().nullable(),
});

export const adminTokenSourceSchema = z.enum(["file", "env", "pairing", "none"]);

export const urlResolutionSourceSchema = z.enum(["settings", "env", "pairing", "default"]);

export const wrapperResolutionSourceSchema = z.enum([
  "settings",
  "env",
  "pairing",
  "manifest",
  "none",
]);

export const grimselHealthRpc = defineRpc({
  name: "grimsel.health",
  input: z.object({
    dboxUrlOverride: z.string().optional(),
  }),
  output: z.object({
    reachable: z.boolean(),
    authenticated: z.boolean(),
    dboxUrl: z.string(),
    health: dboxHealthSchema.nullable(),
    error: z.string().nullable(),
  }),
});

export const grimselGetConfigStatusRpc = defineRpc({
  name: "grimsel.get_config_status",
  input: z.object({}),
  output: z.object({
    adminTokenConfigured: z.boolean(),
    adminTokenSource: adminTokenSourceSchema,
    dboxUrl: z.string(),
    dboxUrlSource: urlResolutionSourceSchema,
    webConsoleUrl: z.string(),
    webConsoleUrlSource: urlResolutionSourceSchema,
    wrapperPath: z.string(),
    wrapperSource: wrapperResolutionSourceSchema,
    wrapperExists: z.boolean(),
    wrapperExecutable: z.boolean(),
    boxBinPath: z.string().nullable(),
    boxBinExecutable: z.boolean(),
    pairingFilePath: z.string(),
    pairingLoaded: z.boolean(),
    pairingError: z.string().nullable(),
    runtimeManifestPath: z.string().nullable(),
    activeTokenCount: z.number(),
    managedProviders: z.array(managedProviderStatusSchema),
  }),
});

export const grimselSetAdminTokenRpc = defineRpc({
  name: "grimsel.set_admin_token",
  input: z.object({
    token: z.string(),
  }),
  output: z.object({
    configured: z.boolean(),
    source: adminTokenSourceSchema,
  }),
});

export const grimselGetAgentOverviewRpc = defineRpc({
  name: "grimsel.get_agent_overview",
  input: z.object({
    paseoAgentId: z.string().optional(),
    workspaceId: z.string().nullable().optional(),
    provider: z.string().optional(),
    grimselAgentId: z.string().optional(),
  }),
  output: z.object({
    reachable: z.boolean(),
    error: z.string().nullable(),
    grimselAgentId: z.string().nullable(),
    groupId: z.string().nullable(),
    conversationId: z.string().nullable(),
    managed: z.boolean(),
    wrapped: z.boolean(),
    protectionState: protectionStateSchema,
    protectionReason: z.string().nullable(),
    launchError: z.string().nullable(),
    health: dboxHealthSchema.nullable(),
    agent: agentAssetSchema.nullable(),
    workspaceAgents: z.array(agentAssetSchema),
    group: groupSummarySchema.nullable(),
    taintState: taintStateResponseSchema.nullable(),
  }),
});

export const grimselListAssetsRpc = defineRpc({
  name: "grimsel.list_assets",
  input: z.object({
    groupId: z.string().optional(),
    status: z.enum(["online", "offline"]).optional(),
  }),
  output: z.object({
    reachable: z.boolean(),
    error: z.string().nullable(),
    health: dboxHealthSchema.nullable(),
    agents: z.array(agentAssetSchema),
    groups: z.array(groupSummarySchema),
    taintState: taintStateResponseSchema.nullable(),
  }),
});

export const grimselGetPoliciesRpc = defineRpc({
  name: "grimsel.get_policies",
  input: z.object({}),
  output: z.object({
    reachable: z.boolean(),
    error: z.string().nullable(),
    policies: getPoliciesResponseSchema.nullable(),
  }),
});

export const grimselQueryAuditRpc = defineRpc({
  name: "grimsel.query_audit",
  input: z.object({
    decision: z.enum(["allow", "deny"]).optional(),
    groupId: z.string().optional(),
    agentId: z.string().optional(),
    action: z.string().optional(),
    policyId: z.string().optional(),
    cursor: z.number().int().optional(),
    limit: z.number().int().min(1).max(200).optional(),
  }),
  output: z.object({
    items: z.array(decisionAuditRecordSchema),
    next_cursor: z.number().nullable().optional(),
    total_matched: z.number().optional(),
  }),
});

export const grimselQuarantineAgentRpc = defineRpc({
  name: "grimsel.quarantine_agent",
  input: z.object({
    agentId: z.string().min(1),
    reason: z.string().trim().min(1).max(256).optional(),
  }),
  output: quarantineResponseSchema,
});

export const grimselUnquarantineAgentRpc = defineRpc({
  name: "grimsel.unquarantine_agent",
  input: z.object({
    agentId: z.string().min(1),
  }),
  output: quarantineResponseSchema,
});

export const grimselResetAgentRiskRpc = defineRpc({
  name: "grimsel.reset_agent_risk",
  input: z.object({
    agentId: z.string().min(1),
  }),
  output: resetRiskResponseSchema,
});

export const grimselCloseTaskRpc = defineRpc({
  name: "grimsel.close_task",
  input: z.object({
    taskId: z.string().min(1),
  }),
  output: closeTaskResponseSchema,
});

export const grimselIssueApprovalRpc = defineRpc({
  name: "grimsel.issue_approval",
  input: z.object({
    objectId: z.string().trim().min(1),
    contentSha256: z.string().trim().min(1),
    toLabel: taintLabelSchema,
    ttlSecs: z.number().int().min(10).max(86400).default(300),
    requester: z.string().trim().min(1).optional(),
    action: z.string().trim().min(1).optional(),
    workspaceId: z.string().trim().min(1).optional(),
    objectVersion: z.number().int().min(0).optional(),
  }),
  output: issueApprovalResponseSchema,
});

export const grimselAuditStreamSub = defineSubscription({
  name: "grimsel.audit_stream",
  input: z.object({
    decision: z.enum(["allow", "deny"]).optional(),
    groupId: z.string().optional(),
    agentId: z.string().optional(),
    action: z.string().optional(),
    lastEventId: z.number().int().optional(),
  }),
  event: z.discriminatedUnion("kind", [
    z.object({
      kind: z.literal("decision"),
      record: decisionAuditRecordSchema,
    }),
    z.object({
      kind: z.literal("lagged"),
      payload: auditLaggedPayloadSchema,
    }),
    z.object({
      kind: z.literal("status"),
      connected: z.boolean(),
      error: z.string().nullable().optional(),
    }),
  ]),
});

export type DboxHealth = z.infer<typeof dboxHealthSchema>;
export type GetPoliciesResponse = z.infer<typeof getPoliciesResponseSchema>;
export type AgentRestrictionSource = z.infer<typeof agentRestrictionSourceSchema>;
export type AgentRestriction = z.infer<typeof agentRestrictionSchema>;
export type AgentAsset = z.infer<typeof agentAssetSchema>;
export type ResetRiskResponse = z.infer<typeof resetRiskResponseSchema>;
export type CloseTaskResponse = z.infer<typeof closeTaskResponseSchema>;
export type GroupSummary = z.infer<typeof groupSummarySchema>;
export type DecisionAuditRecord = z.infer<typeof decisionAuditRecordSchema>;
export type AuditLaggedPayload = z.infer<typeof auditLaggedPayloadSchema>;
export type TaintStateResponse = z.infer<typeof taintStateResponseSchema>;
export type TaintLabel = z.infer<typeof taintLabelSchema>;
export type GrimselAuditStreamEvent = z.infer<typeof grimselAuditStreamSub.event>;
export type ProtectionState = z.infer<typeof protectionStateSchema>;
export type ManagedProviderStatus = z.infer<typeof managedProviderStatusSchema>;
export type AdminTokenSource = z.infer<typeof adminTokenSourceSchema>;
export type UrlResolutionSource = z.infer<typeof urlResolutionSourceSchema>;
export type WrapperResolutionSource = z.infer<typeof wrapperResolutionSourceSchema>;
