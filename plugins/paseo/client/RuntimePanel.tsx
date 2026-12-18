import type { PluginTheme } from "@getpaseo/plugin";
import {
  type PluginAgentPanelProps,
  type PluginTab,
  type PluginWorkspacePanelProps,
  useAgent,
  useRpc,
  useSettings,
  useSubscription,
  useTabState,
  useWorkspace,
} from "@getpaseo/plugin/client";
import {
  Icon,
  Loading,
  ScrollView,
  TextInput,
  copyText,
  useToast,
} from "@getpaseo/plugin/client/ui";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Pressable, Text, View } from "react-native";
import { z } from "zod";
import {
  applyAuditRecordToApprovalDraft,
  canSubmitApprovalDraft,
  validateApprovalFormInput,
} from "../shared/approvalForm";
import {
  type AgentAsset,
  type AuditLaggedPayload,
  type DecisionAuditRecord,
  grimselAuditStreamSub,
  grimselCloseTaskRpc,
  grimselGetAgentOverviewRpc,
  grimselGetPoliciesRpc,
  grimselIssueApprovalRpc,
  grimselQuarantineAgentRpc,
  grimselQueryAuditRpc,
  grimselResetAgentRiskRpc,
  grimselUnquarantineAgentRpc,
} from "../shared/contracts";
import {
  buildAgentListKey,
  describeAgentWideActionScope,
  getHealthErrorMessage,
  isAgentRowSelected,
  isHealthStorageError,
  isHealthUnhealthy,
  resolveFocusedWorkspaceAgent,
} from "../shared/pillState";
import {
  DEFAULT_DBOX_URL,
  DEFAULT_WEB_CONSOLE_URL,
  grimselSettings,
} from "../shared/settings";
import {
  type BrowserNavigationLike,
  type ConsoleDeepLinkTarget,
  buildConsoleDeepLink,
  computeEgressBudget,
  formatBytes,
  formatRelativeNs,
  formatShortHash,
  formatTimestampNs,
  getAgentStatusTone,
  getDecisionTone,
  getErrorMessage,
  getProtectionStateLabel,
  getProtectionStateTone,
  getTaintCount,
  grimselQueryKeys,
  openWebConsoleUrl,
  resolveFontSizes,
} from "./themeHelpers";
import {
  ActionButton,
  AlertBanner,
  Card,
  FilterChip,
  MONOSPACE_FONT,
  MetricTile,
  ProgressBar,
  StatusBadge,
} from "./uiPrimitives";

type RuntimeTabKey = "overview" | "audit" | "policy";

const runtimeTabStateSchema = z.object({
  activeTab: z.enum(["overview", "audit", "policy"]),
});

const DEFAULT_RUNTIME_TAB_STATE: z.infer<typeof runtimeTabStateSchema> = {
  activeTab: "overview",
};

const MAX_LIVE_AUDIT_ITEMS = 200;
const MAX_RESYNC_PAGES = 10;
const RESYNC_PAGE_LIMIT = 100;

function AuditStreamTab({
  theme,
  compact,
  grimselAgentId,
  defaultRequesterAgentId,
  groupId,
  showAgentColumn,
}: {
  theme: PluginTheme;
  compact: boolean;
  grimselAgentId?: string;
  defaultRequesterAgentId?: string;
  groupId?: string;
  showAgentColumn: boolean;
}) {
  const fonts = resolveFontSizes(theme);
  const toast = useToast();
  const queryAudit = useRpc(grimselQueryAuditRpc);
  const issueApproval = useRpc(grimselIssueApprovalRpc);

  const [decisionFilter, setDecisionFilter] = useState<"all" | "deny" | "allow">("all");
  const [actionInput, setActionInput] = useState("");
  const [debouncedAction, setDebouncedAction] = useState("");
  const [liveItems, setLiveItems] = useState<DecisionAuditRecord[]>([]);
  const [historyItems, setHistoryItems] = useState<DecisionAuditRecord[]>([]);
  const [nextCursor, setNextCursor] = useState<number | null>(null);
  const [totalMatched, setTotalMatched] = useState<number | null>(null);
  const [loadingHistory, setLoadingHistory] = useState(false);
  const [loadingMore, setLoadingMore] = useState(false);
  const [historyError, setHistoryError] = useState<string | null>(null);
  const [lagged, setLagged] = useState<AuditLaggedPayload | null>(null);
  const [streamStatusError, setStreamStatusError] = useState<string | null>(null);
  const [streamConnected, setStreamConnected] = useState(false);
  const [expandedIds, setExpandedIds] = useState<Record<number, boolean>>({});

  const [showApprovalForm, setShowApprovalForm] = useState(false);
  const [approvalAction, setApprovalAction] = useState<"taint:declassify" | "taint:endorse">(
    "taint:declassify",
  );
  const [objectId, setObjectId] = useState("");
  const [contentSha256, setContentSha256] = useState("");
  const [workspaceIdInput, setWorkspaceIdInput] = useState(groupId ?? "");
  const [selectedApprovalAuditRecord, setSelectedApprovalAuditRecord] =
    useState<DecisionAuditRecord | null>(null);
  const [objectVersionText, setObjectVersionText] = useState("");
  const [confLabelsText, setConfLabelsText] = useState("");
  const [integLabelsText, setIntegLabelsText] = useState("");
  const [ttlSecsText, setTtlSecsText] = useState("300");
  const [requester, setRequester] = useState(
    () => grimselAgentId ?? defaultRequesterAgentId ?? "",
  );
  const [approvalResult, setApprovalResult] = useState<{
    release_approval: string;
    approval_token?: string;
    nonce: string;
    expires_at_ns: number;
  } | null>(null);

  useEffect(() => {
    if (!selectedApprovalAuditRecord && groupId && workspaceIdInput.trim().length === 0) {
      setWorkspaceIdInput(groupId);
    }
  }, [groupId, selectedApprovalAuditRecord, workspaceIdInput]);

  useEffect(() => {
    const candidate = grimselAgentId ?? defaultRequesterAgentId ?? "";
    if (!selectedApprovalAuditRecord && candidate && requester.trim().length === 0) {
      setRequester(candidate);
    }
  }, [grimselAgentId, defaultRequesterAgentId, requester, selectedApprovalAuditRecord]);

  useEffect(() => {
    const timer = setTimeout(() => {
      setDebouncedAction(actionInput.trim());
    }, 300);
    return () => clearTimeout(timer);
  }, [actionInput]);

  const requestSeqRef = useRef(0);
  const seenAuditIdsRef = useRef<Set<number>>(new Set());

  useEffect(() => {
    const next = new Set<number>();
    for (const item of historyItems) {
      next.add(item.audit_id);
    }
    for (const item of liveItems) {
      next.add(item.audit_id);
    }
    seenAuditIdsRef.current = next;
  }, [historyItems, liveItems]);

  const loadHistory = useCallback(
    async (cursor?: number) => {
      const seq = ++requestSeqRef.current;
      const isPagination = cursor !== undefined;
      if (isPagination) {
        setLoadingMore(true);
      } else {
        setLoadingHistory(true);
        setHistoryError(null);
      }
      try {
        const res = await queryAudit({
          decision: decisionFilter === "all" ? undefined : decisionFilter,
          agentId: grimselAgentId,
          groupId: grimselAgentId ? undefined : groupId,
          action: debouncedAction || undefined,
          cursor,
          limit: 30,
        });
        if (seq !== requestSeqRef.current) return;
        setNextCursor(res.next_cursor ?? null);
        if (res.total_matched !== undefined) {
          setTotalMatched(res.total_matched);
        }
        if (isPagination) {
          setHistoryItems((prev) => {
            const seen = new Set(prev.map((item) => item.audit_id));
            const merged = [...prev];
            for (const item of res.items) {
              if (!seen.has(item.audit_id)) {
                seen.add(item.audit_id);
                merged.push(item);
              }
            }
            return merged;
          });
        } else {
          setHistoryItems(res.items);
        }
      } catch (err) {
        if (seq !== requestSeqRef.current) return;
        setHistoryError(getErrorMessage(err, "加载历史审计记录失败"));
      } finally {
        if (seq === requestSeqRef.current) {
          setLoadingHistory(false);
          setLoadingMore(false);
        }
      }
    },
    [queryAudit, decisionFilter, grimselAgentId, groupId, debouncedAction],
  );

  const resyncLaggedHistory = useCallback(async () => {
    const seq = ++requestSeqRef.current;
    setLoadingHistory(true);
    setHistoryError(null);

    const previouslySeen = new Set(seenAuditIdsRef.current);
    const collected = new Map<number, DecisionAuditRecord>();
    let cursor: number | undefined;
    let lastNextCursor: number | null = null;
    let latestTotalMatched: number | undefined;
    let pages = 0;

    try {
      while (pages < MAX_RESYNC_PAGES) {
        pages += 1;
        const res = await queryAudit({
          decision: decisionFilter === "all" ? undefined : decisionFilter,
          agentId: grimselAgentId,
          groupId: grimselAgentId ? undefined : groupId,
          action: debouncedAction || undefined,
          cursor,
          limit: RESYNC_PAGE_LIMIT,
        });
        if (seq !== requestSeqRef.current) return;

        lastNextCursor = res.next_cursor ?? null;
        if (res.total_matched !== undefined) {
          latestTotalMatched = res.total_matched;
        }

        if (res.items.length === 0) {
          break;
        }

        let reachedSeen = false;
        for (const item of res.items) {
          collected.set(item.audit_id, item);
          if (previouslySeen.has(item.audit_id)) {
            reachedSeen = true;
          }
        }

        if (
          reachedSeen ||
          res.next_cursor == null ||
          res.next_cursor === cursor
        ) {
          break;
        }
        cursor = res.next_cursor;
      }

      if (seq !== requestSeqRef.current) return;

      if (latestTotalMatched !== undefined) {
        setTotalMatched(latestTotalMatched);
      }
      setHistoryItems((prev) => {
        const merged = new Map<number, DecisionAuditRecord>();
        for (const item of prev) {
          merged.set(item.audit_id, item);
        }
        for (const item of collected.values()) {
          merged.set(item.audit_id, item);
        }
        return Array.from(merged.values()).sort((a, b) => b.audit_id - a.audit_id);
      });
      setNextCursor((prevCursor) => {
        if (lastNextCursor == null) {
          return prevCursor;
        }
        return prevCursor == null ? lastNextCursor : Math.min(prevCursor, lastNextCursor);
      });
      setLagged(null);
    } catch (err) {
      if (seq !== requestSeqRef.current) return;
      setHistoryError(getErrorMessage(err, "补齐积压审计记录失败"));
    } finally {
      if (seq === requestSeqRef.current) {
        setLoadingHistory(false);
        setLoadingMore(false);
      }
    }
  }, [queryAudit, decisionFilter, grimselAgentId, groupId, debouncedAction]);

  useEffect(() => {
    setLiveItems([]);
    setHistoryItems([]);
    setNextCursor(null);
    setTotalMatched(null);
    setLagged(null);
    setStreamStatusError(null);
    void loadHistory(undefined);
  }, [loadHistory]);

  const subInput = useMemo(
    () => ({
      decision: decisionFilter === "all" ? undefined : decisionFilter,
      agentId: grimselAgentId,
      groupId: grimselAgentId ? undefined : groupId,
      action: debouncedAction || undefined,
    }),
    [decisionFilter, grimselAgentId, groupId, debouncedAction],
  );

  const subState = useSubscription(grimselAuditStreamSub, subInput, (event) => {
    if (event.kind === "decision") {
      setStreamConnected(true);
      setStreamStatusError(null);
      setLiveItems((prev) => {
        if (prev.some((item) => item.audit_id === event.record.audit_id)) {
          return prev;
        }
        return [event.record, ...prev].slice(0, MAX_LIVE_AUDIT_ITEMS);
      });
      return;
    }
    if (event.kind === "lagged") {
      setLagged(event.payload);
      return;
    }
    if (event.kind === "status") {
      setStreamConnected(event.connected);
      setStreamStatusError(event.error ?? null);
    }
  });

  const mergedRecords = useMemo(() => {
    const byId = new Map<number, DecisionAuditRecord>();
    for (const item of historyItems) {
      byId.set(item.audit_id, item);
    }
    for (const item of liveItems) {
      byId.set(item.audit_id, item);
    }
    return Array.from(byId.values()).sort((a, b) => b.audit_id - a.audit_id);
  }, [historyItems, liveItems]);

  const approvalSubmitCheck = useMemo(
    () =>
      canSubmitApprovalDraft(
        {
          objectId,
          contentSha256,
          ttlSecsText,
          objectVersionText,
          requester,
          workspaceId: workspaceIdInput,
          action: approvalAction,
          confLabelsText,
          integLabelsText,
        },
        selectedApprovalAuditRecord,
        grimselAgentId ?? defaultRequesterAgentId,
      ),
    [
      approvalAction,
      confLabelsText,
      contentSha256,
      defaultRequesterAgentId,
      grimselAgentId,
      integLabelsText,
      objectId,
      objectVersionText,
      requester,
      selectedApprovalAuditRecord,
      ttlSecsText,
      workspaceIdInput,
    ],
  );

  const approvalMutation = useMutation({
    mutationFn: async () => {
      const readiness = canSubmitApprovalDraft(
        {
          objectId,
          contentSha256,
          ttlSecsText,
          objectVersionText,
          requester,
          workspaceId: workspaceIdInput,
          action: approvalAction,
          confLabelsText,
          integLabelsText,
        },
        selectedApprovalAuditRecord,
        grimselAgentId ?? defaultRequesterAgentId,
      );
      if (!readiness.canSubmit) {
        throw new Error(readiness.reason ?? "审批表单字段不完整或与当前选中审计记录不一致");
      }
      const payload = validateApprovalFormInput({
        objectId,
        contentSha256,
        ttlSecsText,
        objectVersionText,
        requester,
        workspaceId: workspaceIdInput,
        action: approvalAction,
        confLabelsText,
        integLabelsText,
      });
      return issueApproval(payload);
    },
    onSuccess: (res) => {
      setApprovalResult(res);
      toast.show("一次性脱敏审批令牌签发成功", { variant: "success" });
    },
    onError: (err) => {
      toast.error(getErrorMessage(err, "脱敏审批签发失败"));
    },
  });

  const handleCopy = async (text: string, label: string) => {
    try {
      await copyText(text);
      toast.show(`已复制${label}`, { variant: "success" });
    } catch (err) {
      toast.error(getErrorMessage(err, `复制${label}失败`));
    }
  };

  const toggleExpand = (auditId: number) => {
    setExpandedIds((prev) => ({
      ...prev,
      [auditId]: !prev[auditId],
    }));
  };

  const streamTone =
    subState.status === "error" || streamStatusError
      ? "danger"
      : subState.status === "live" && streamConnected
        ? "success"
        : subState.status === "connecting"
          ? "warning"
          : "muted";

  const streamLabel =
    subState.status === "error"
      ? "订阅错误"
      : streamStatusError
        ? "流重连中"
        : subState.status === "live"
          ? "实时 SSE"
          : subState.status === "connecting"
            ? "连接 SSE..."
            : "流已关闭";

  const inputStyle = {
    borderWidth: 1,
    borderColor: theme.colors.border,
    borderRadius: 8,
    paddingHorizontal: 10,
    paddingVertical: compact ? 7 : 8,
    color: theme.colors.foreground,
    backgroundColor: theme.colors.surface2,
    fontSize: fonts.sm,
  } as const;

  return (
    <View style={{ gap: 10 }}>
      <Card theme={theme} padding={10}>
        <View
          style={{
            flexDirection: "row",
            alignItems: "center",
            justifyContent: "space-between",
            flexWrap: "wrap",
            gap: 8,
          }}
        >
          <View style={{ flexDirection: "row", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
            <StatusBadge theme={theme} showDot tone={streamTone} label={streamLabel} />
            <Text style={{ color: theme.colors.foregroundMuted, fontSize: fonts.sm }}>
              已显示 {mergedRecords.length}
              {totalMatched != null ? ` / 匹配 ${totalMatched}` : ""}
            </Text>
          </View>
          <View style={{ flexDirection: "row", gap: 6 }}>
            <ActionButton
              theme={theme}
              compact
              tone={showApprovalForm ? "accent" : "muted"}
              solid={showApprovalForm}
              icon="CheckCircle"
              label="脱敏审批"
              onPress={() => setShowApprovalForm((v) => !v)}
            />
            <ActionButton
              theme={theme}
              compact
              tone="muted"
              icon="RefreshCw"
              label="刷新"
              disabled={loadingHistory}
              onPress={() => {
                if (lagged) {
                  void resyncLaggedHistory();
                } else {
                  void loadHistory(undefined);
                }
              }}
            />
          </View>
        </View>

        <View style={{ flexDirection: "row", flexWrap: "wrap", gap: 6 }}>
          <FilterChip
            theme={theme}
            label="全部"
            active={decisionFilter === "all"}
            onPress={() => setDecisionFilter("all")}
          />
          <FilterChip
            theme={theme}
            label="仅拦截 (Deny)"
            active={decisionFilter === "deny"}
            onPress={() => setDecisionFilter("deny")}
          />
          <FilterChip
            theme={theme}
            label="仅放行 (Allow)"
            active={decisionFilter === "allow"}
            onPress={() => setDecisionFilter("allow")}
          />
        </View>

        <View style={{ flexDirection: "row", alignItems: "center", gap: 6 }}>
          <View style={{ flex: 1 }}>
            <TextInput
              value={actionInput}
              onChangeText={setActionInput}
              placeholder="按 action 筛选（如 fs:read、http:request、shell:exec）"
              placeholderTextColor={theme.colors.foregroundMuted}
              autoCapitalize="none"
              autoCorrect={false}
              style={inputStyle}
            />
          </View>
          {actionInput.length > 0 ? (
            <ActionButton
              theme={theme}
              compact
              tone="muted"
              icon="X"
              label="清除"
              onPress={() => setActionInput("")}
            />
          ) : null}
        </View>

        {streamStatusError ? (
          <Text style={{ color: theme.colors.statusWarning, fontSize: fonts.sm }}>
            SSE 提示: {streamStatusError}
          </Text>
        ) : null}
      </Card>

      {lagged ? (
        <AlertBanner
          theme={theme}
          tone="warning"
          icon="AlertTriangle"
          title={`实时流检测到事件积压（跳过 ${lagged.skipped} 条）`}
          message={`最后事件 ID: ${lagged.last_audit_id}${lagged.resync_required ? "，将按游标分页拉取直至衔接已加载记录。" : ""}`}
          trailing={
            <ActionButton
              theme={theme}
              compact
              tone="warning"
              icon="RefreshCw"
              label={loadingHistory ? "同步中..." : "同步历史"}
              disabled={loadingHistory}
              onPress={() => {
                void resyncLaggedHistory();
              }}
            />
          }
        />
      ) : null}

      {showApprovalForm ? (
        <Card theme={theme} borderColor={theme.colors.accent}>
          <View
            style={{
              flexDirection: "row",
              alignItems: "center",
              justifyContent: "space-between",
              gap: 8,
            }}
          >
            <View style={{ flexDirection: "row", alignItems: "center", gap: 6 }}>
              <Icon name="CheckCircle" size={16} color={theme.colors.accent} />
              <Text
                style={{
                  color: theme.colors.foreground,
                  fontSize: fonts.base,
                  fontWeight: "700",
                }}
              >
                人工脱敏审批签发
              </Text>
            </View>
            <ActionButton
              theme={theme}
              compact
              tone="muted"
              label="收起"
              onPress={() => setShowApprovalForm(false)}
            />
          </View>
          <Text style={{ color: theme.colors.foregroundMuted, fontSize: fonts.sm }}>
            为受控污点对象的降级/脱敏操作签发一次性 Release Approval（调用 POST /v1/approvals）。
          </Text>

          <View style={{ gap: 8 }}>
            <View style={{ gap: 4 }}>
              <Text style={{ color: theme.colors.foregroundMuted, fontSize: fonts.sm }}>
                释放动作 (action)
              </Text>
              <View style={{ flexDirection: "row", flexWrap: "wrap", gap: 6 }}>
                <FilterChip
                  theme={theme}
                  label="taint:declassify (密级脱敏)"
                  active={approvalAction === "taint:declassify"}
                  onPress={() => {
                    setApprovalAction("taint:declassify");
                    setApprovalResult(null);
                  }}
                />
                <FilterChip
                  theme={theme}
                  label="taint:endorse (完整性背书)"
                  active={approvalAction === "taint:endorse"}
                  onPress={() => {
                    setApprovalAction("taint:endorse");
                    setApprovalResult(null);
                  }}
                />
              </View>
            </View>

            <View style={{ gap: 4 }}>
              <Text style={{ color: theme.colors.foregroundMuted, fontSize: fonts.sm }}>
                目标对象 ID (objectId) *
              </Text>
              <TextInput
                value={objectId}
                onChangeText={(val) => {
                  setObjectId(val);
                  setApprovalResult(null);
                }}
                placeholder="例如 inode:1:42:0 或 path:/workspace/outbox/report.md"
                placeholderTextColor={theme.colors.foregroundMuted}
                autoCapitalize="none"
                autoCorrect={false}
                style={inputStyle}
              />
            </View>

            <View style={{ gap: 4 }}>
              <Text style={{ color: theme.colors.foregroundMuted, fontSize: fonts.sm }}>
                内容摘要 (contentSha256) *
              </Text>
              <TextInput
                value={contentSha256}
                onChangeText={(val) => {
                  setContentSha256(val);
                  setApprovalResult(null);
                }}
                placeholder="输入 64 位 SHA-256 十六进制哈希"
                placeholderTextColor={theme.colors.foregroundMuted}
                autoCapitalize="none"
                autoCorrect={false}
                style={{ ...inputStyle, fontFamily: MONOSPACE_FONT, fontSize: fonts.code }}
              />
            </View>

            <View
              style={{
                flexDirection: compact ? "column" : "row",
                gap: 8,
              }}
            >
              <View style={{ flex: 1, gap: 4 }}>
                <Text style={{ color: theme.colors.foregroundMuted, fontSize: fonts.sm }}>
                  工作区 (workspaceId)
                </Text>
                <TextInput
                  value={workspaceIdInput}
                  onChangeText={(val) => {
                    setWorkspaceIdInput(val);
                    setApprovalResult(null);
                  }}
                  placeholder="例如 default 或 prod-service"
                  placeholderTextColor={theme.colors.foregroundMuted}
                  autoCapitalize="none"
                  autoCorrect={false}
                  style={inputStyle}
                />
              </View>
              <View style={{ flex: 1, gap: 4 }}>
                <Text style={{ color: theme.colors.foregroundMuted, fontSize: fonts.sm }}>
                  对象版本 (objectVersion)
                </Text>
                <TextInput
                  value={objectVersionText}
                  onChangeText={(val) => {
                    setObjectVersionText(val);
                    setApprovalResult(null);
                  }}
                  placeholder="可选，非负整数（如 1）"
                  placeholderTextColor={theme.colors.foregroundMuted}
                  keyboardType="numeric"
                  style={inputStyle}
                />
              </View>
            </View>

            <View
              style={{
                flexDirection: compact ? "column" : "row",
                gap: 8,
              }}
            >
              <View style={{ flex: 1, gap: 4 }}>
                <Text style={{ color: theme.colors.foregroundMuted, fontSize: fonts.sm }}>
                  目标保密标签 conf（逗号分隔，留空清空）
                </Text>
                <TextInput
                  value={confLabelsText}
                  onChangeText={(val) => {
                    setConfLabelsText(val);
                    setApprovalResult(null);
                  }}
                  placeholder="留空清空，或填写如 secret:env"
                  placeholderTextColor={theme.colors.foregroundMuted}
                  autoCapitalize="none"
                  autoCorrect={false}
                  style={inputStyle}
                />
              </View>
              <View style={{ flex: 1, gap: 4 }}>
                <Text style={{ color: theme.colors.foregroundMuted, fontSize: fonts.sm }}>
                  目标完整性标签 integ（逗号分隔，留空表示无缺陷）
                </Text>
                <TextInput
                  value={integLabelsText}
                  onChangeText={(val) => {
                    setIntegLabelsText(val);
                    setApprovalResult(null);
                  }}
                  placeholder="留空表示 clean，或填写如 untrusted:web"
                  placeholderTextColor={theme.colors.foregroundMuted}
                  autoCapitalize="none"
                  autoCorrect={false}
                  style={inputStyle}
                />
              </View>
            </View>

            <View
              style={{
                flexDirection: compact ? "column" : "row",
                gap: 8,
              }}
            >
              <View style={{ flex: 1, gap: 4 }}>
                <Text style={{ color: theme.colors.foregroundMuted, fontSize: fonts.sm }}>
                  有效期 TTL（秒，10–86400）
                </Text>
                <TextInput
                  value={ttlSecsText}
                  onChangeText={(val) => {
                    setTtlSecsText(val);
                    setApprovalResult(null);
                  }}
                  placeholder="300"
                  placeholderTextColor={theme.colors.foregroundMuted}
                  keyboardType="numeric"
                  style={inputStyle}
                />
              </View>
              <View style={{ flex: 1, gap: 4 }}>
                <Text style={{ color: theme.colors.foregroundMuted, fontSize: fonts.sm }}>
                  申请主体 Agent ID (requester) *
                </Text>
                <TextInput
                  value={requester}
                  onChangeText={(val) => {
                    setRequester(val);
                    setApprovalResult(null);
                  }}
                  placeholder={grimselAgentId ?? defaultRequesterAgentId ?? "例如 paseo-grimsel-claude-..."}
                  placeholderTextColor={theme.colors.foregroundMuted}
                  autoCapitalize="none"
                  autoCorrect={false}
                  style={inputStyle}
                />
              </View>
            </View>

            {selectedApprovalAuditRecord ? (
              <Text style={{ color: theme.colors.foregroundMuted, fontSize: fonts.sm }}>
                当前绑定审计记录：#{selectedApprovalAuditRecord.audit_id} ({selectedApprovalAuditRecord.agent_id} · {selectedApprovalAuditRecord.action})
              </Text>
            ) : null}

            {!approvalSubmitCheck.canSubmit && approvalSubmitCheck.reason ? (
              <Text style={{ color: theme.colors.statusWarning, fontSize: fonts.sm }}>
                {approvalSubmitCheck.reason}
              </Text>
            ) : null}

            <ActionButton
              theme={theme}
              solid
              tone="accent"
              icon="CheckCircle"
              label={approvalMutation.isPending ? "签发中..." : "签发一次性审批令牌"}
              disabled={approvalMutation.isPending || !approvalSubmitCheck.canSubmit}
              onPress={() => approvalMutation.mutate()}
            />
          </View>

          {approvalResult ? (
            <View
              style={{
                padding: 10,
                borderRadius: 8,
                borderWidth: 1,
                borderColor: theme.colors.statusSuccess,
                backgroundColor: theme.colors.surface2,
                gap: 6,
              }}
            >
              <View
                style={{
                  flexDirection: "row",
                  alignItems: "center",
                  justifyContent: "space-between",
                  gap: 8,
                }}
              >
                <Text
                  style={{
                    color: theme.colors.statusSuccess,
                    fontSize: fonts.sm,
                    fontWeight: "700",
                  }}
                >
                  一次性审批令牌（请立即复制使用）
                </Text>
                <ActionButton
                  theme={theme}
                  compact
                  solid
                  tone="success"
                  icon="Copy"
                  label="复制审批凭证"
                  onPress={() => {
                    void handleCopy(
                      approvalResult.release_approval || approvalResult.approval_token || "",
                      "审批凭证",
                    );
                  }}
                />
              </View>
              <Text
                selectable
                style={{
                  color: theme.colors.foreground,
                  fontFamily: MONOSPACE_FONT,
                  fontSize: fonts.code,
                }}
              >
                {approvalResult.release_approval || approvalResult.approval_token || ""}
              </Text>
              <Text style={{ color: theme.colors.foregroundMuted, fontSize: fonts.sm }}>
                Nonce: {approvalResult.nonce} · 过期:{" "}
                {formatTimestampNs(approvalResult.expires_at_ns, true)}
              </Text>
            </View>
          ) : null}
        </Card>
      ) : null}

      {historyError ? (
        <AlertBanner
          theme={theme}
          tone="danger"
          title="审计查询失败"
          message={historyError}
          trailing={
            <ActionButton
              theme={theme}
              compact
              tone="danger"
              label="重试"
              onPress={() => {
                void loadHistory(undefined);
              }}
            />
          }
        />
      ) : null}

      {loadingHistory && mergedRecords.length === 0 ? (
        <Card theme={theme}>
          <Text style={{ color: theme.colors.foregroundMuted, fontSize: fonts.sm }}>
            正在加载审计事件...
          </Text>
        </Card>
      ) : mergedRecords.length === 0 ? (
        <Card theme={theme}>
          <Text style={{ color: theme.colors.foregroundMuted, fontSize: fonts.sm }}>
            当前筛选条件下暂无审计决策记录。
          </Text>
        </Card>
      ) : (
        <View style={{ gap: 8 }}>
          {mergedRecords.map((record) => {
            const expanded = expandedIds[record.audit_id] === true;
            const tone = getDecisionTone(record.decision);
            return (
              <Card
                key={record.audit_id}
                theme={theme}
                padding={10}
                borderColor={
                  record.decision === "deny"
                    ? theme.colors.statusDanger
                    : theme.colors.border
                }
              >
                <Pressable
                  accessibilityRole="button"
                  onPress={() => toggleExpand(record.audit_id)}
                  style={{ gap: 6 }}
                >
                  <View
                    style={{
                      flexDirection: "row",
                      alignItems: "center",
                      justifyContent: "space-between",
                      gap: 8,
                    }}
                  >
                    <View
                      style={{
                        flexDirection: "row",
                        alignItems: "center",
                        gap: 6,
                        flex: 1,
                      }}
                    >
                      <Icon
                        name={expanded ? "ChevronDown" : "ChevronRight"}
                        size={14}
                        color={theme.colors.foregroundMuted}
                      />
                      <StatusBadge
                        theme={theme}
                        tone={tone}
                        label={record.decision === "deny" ? "DENY" : "ALLOW"}
                      />
                      <Text
                        numberOfLines={1}
                        style={{
                          color: theme.colors.foreground,
                          fontFamily: MONOSPACE_FONT,
                          fontSize: fonts.code,
                          fontWeight: "600",
                          flex: 1,
                        }}
                      >
                        {record.action}
                      </Text>
                    </View>
                    <Text
                      style={{
                        color: theme.colors.foregroundMuted,
                        fontSize: fonts.sm,
                      }}
                    >
                      {formatTimestampNs(record.ts_ns)}
                    </Text>
                  </View>

                  <View
                    style={{
                      flexDirection: "row",
                      alignItems: "center",
                      flexWrap: "wrap",
                      gap: 8,
                    }}
                  >
                    <Text style={{ color: theme.colors.foregroundMuted, fontSize: fonts.sm }}>
                      #{record.audit_id} · gen-{record.generation}
                    </Text>
                    {showAgentColumn ? (
                      <Text
                        numberOfLines={1}
                        style={{
                          color: theme.colors.foregroundMuted,
                          fontFamily: MONOSPACE_FONT,
                          fontSize: fonts.code,
                        }}
                      >
                        {record.agent_id}
                      </Text>
                    ) : null}
                    {record.determining_policies.length > 0 ? (
                      <Text
                        numberOfLines={1}
                        style={{
                          color: theme.colors.foregroundMuted,
                          fontSize: fonts.sm,
                        }}
                      >
                        策略: {record.determining_policies.join(", ")}
                      </Text>
                    ) : null}
                  </View>
                </Pressable>

                {expanded ? (
                  <View
                    style={{
                      paddingTop: 8,
                      borderTopWidth: 1,
                      borderTopColor: theme.colors.border,
                      gap: 8,
                    }}
                  >
                    <View style={{ gap: 4 }}>
                      <Text
                        style={{
                          color: theme.colors.foregroundMuted,
                          fontSize: fonts.sm,
                          fontWeight: "600",
                        }}
                      >
                        命中策略 (Determining Policies)
                      </Text>
                      {record.determining_policies.length > 0 ? (
                        <View style={{ flexDirection: "row", flexWrap: "wrap", gap: 4 }}>
                          {record.determining_policies.map((pid) => (
                            <StatusBadge
                              key={pid}
                              theme={theme}
                              tone={record.decision === "deny" ? "danger" : "accent"}
                              label={pid}
                            />
                          ))}
                        </View>
                      ) : (
                        <Text style={{ color: theme.colors.foregroundMuted, fontSize: fonts.sm }}>
                          无显式命中策略
                        </Text>
                      )}
                    </View>

                    {record.errors.length > 0 ? (
                      <View style={{ gap: 3 }}>
                        <Text
                          style={{
                            color: theme.colors.statusDanger,
                            fontSize: fonts.sm,
                            fontWeight: "600",
                          }}
                        >
                          评估错误
                        </Text>
                        {record.errors.map((errMsg, idx) => (
                          <Text
                            key={`${record.audit_id}-err-${idx}`}
                            style={{ color: theme.colors.statusDanger, fontSize: fonts.sm }}
                          >
                            • {errMsg}
                          </Text>
                        ))}
                      </View>
                    ) : null}

                    {record.delegation ? (
                      <View
                        style={{
                          padding: 8,
                          borderRadius: 6,
                          backgroundColor: theme.colors.surface2,
                          gap: 3,
                        }}
                      >
                        <Text
                          style={{
                            color: theme.colors.foreground,
                            fontSize: fonts.sm,
                            fontWeight: "600",
                          }}
                        >
                          多跳委托链 (Delegation)
                        </Text>
                        <Text style={{ color: theme.colors.foregroundMuted, fontSize: fonts.sm }}>
                          Origin: {record.delegation.origin} · Hops: {record.delegation.hop_count} ·
                          Scope: {record.delegation.in_scope ? "合规 (in_scope)" : "越界"}
                        </Text>
                        <Text
                          style={{
                            color: theme.colors.foregroundMuted,
                            fontFamily: MONOSPACE_FONT,
                            fontSize: fonts.code,
                          }}
                        >
                          {record.delegation.chain.join(" -> ") || "--"}
                        </Text>
                      </View>
                    ) : null}

                    {record.taints ? (
                      <View
                        style={{
                          padding: 8,
                          borderRadius: 6,
                          backgroundColor: theme.colors.surface2,
                          gap: 4,
                        }}
                      >
                        <View
                          style={{
                            flexDirection: "row",
                            alignItems: "center",
                            justifyContent: "space-between",
                            gap: 6,
                          }}
                        >
                          <Text
                            style={{
                              color: theme.colors.foreground,
                              fontSize: fonts.sm,
                              fontWeight: "600",
                            }}
                          >
                            白盒污点与风险快照 (Taints)
                          </Text>
                          <StatusBadge
                            theme={theme}
                            tone={record.taints.risk > 0 ? "warning" : "muted"}
                            label={`Risk ${record.taints.risk}`}
                          />
                        </View>
                        <Text style={{ color: theme.colors.foregroundMuted, fontSize: fonts.sm }}>
                          conf:[{record.taints.conf.join(", ") || "clean"}] · integ:[
                          {record.taints.integ.join(", ") || "trusted"}]
                        </Text>
                        {(record.taints.conf_classes && record.taints.conf_classes.length > 0) ||
                        (record.taints.integ_classes && record.taints.integ_classes.length > 0) ? (
                          <Text
                            style={{
                              color: theme.colors.foregroundMuted,
                              fontFamily: MONOSPACE_FONT,
                              fontSize: fonts.code,
                            }}
                          >
                            conf_classes:[{(record.taints.conf_classes ?? []).join(", ") || "none"}] ·
                            integ_classes:[{(record.taints.integ_classes ?? []).join(", ") || "none"}]
                          </Text>
                        ) : null}
                        {(record.taints.payload_conf && record.taints.payload_conf.length > 0) ||
                        (record.taints.payload_conf_classes &&
                          record.taints.payload_conf_classes.length > 0) ||
                        (record.taints.payload_integ && record.taints.payload_integ.length > 0) ? (
                          <Text
                            style={{
                              color: theme.colors.foregroundMuted,
                              fontFamily: MONOSPACE_FONT,
                              fontSize: fonts.code,
                            }}
                          >
                            payload_conf:[
                            {(
                              record.taints.payload_conf_classes ??
                              record.taints.payload_conf ??
                              []
                            ).join(", ") || "clean"}
                            ]
                            {record.taints.payload_integ && record.taints.payload_integ.length > 0
                              ? ` · payload_integ:[${record.taints.payload_integ.join(", ")}]`
                              : ""}
                          </Text>
                        ) : null}
                      </View>
                    ) : null}

                    {(record.resource_tags && record.resource_tags.length > 0) ||
                    (record.roles && record.roles.length > 0) ? (
                      <View
                        style={{
                          flexDirection: "row",
                          flexWrap: "wrap",
                          gap: 6,
                        }}
                      >
                        {(record.roles ?? []).map((role) => (
                          <StatusBadge
                            key={`role-${record.audit_id}-${role}`}
                            theme={theme}
                            tone="accent"
                            label={`role:${role}`}
                          />
                        ))}
                        {(record.resource_tags ?? []).map((tag) => (
                          <StatusBadge
                            key={`tag-${record.audit_id}-${tag}`}
                            theme={theme}
                            tone="muted"
                            label={`res:${tag}`}
                          />
                        ))}
                      </View>
                    ) : null}

                    <View style={{ gap: 4 }}>
                      <View
                        style={{
                          flexDirection: "row",
                          alignItems: "center",
                          justifyContent: "space-between",
                          gap: 6,
                        }}
                      >
                        <Text
                          style={{
                            color: theme.colors.foregroundMuted,
                            fontSize: fonts.sm,
                            fontWeight: "600",
                          }}
                        >
                          请求参数 (Input JSON)
                        </Text>
                        <View style={{ flexDirection: "row", gap: 6 }}>
                          {record.decision === "deny" ? (
                            <ActionButton
                              theme={theme}
                              compact
                              tone="accent"
                              label="去脱敏审批"
                              onPress={() => {
                                const nextDraft = applyAuditRecordToApprovalDraft(
                                  record,
                                  grimselAgentId ?? defaultRequesterAgentId,
                                  ttlSecsText || "300",
                                );
                                setSelectedApprovalAuditRecord(record);
                                setObjectId(nextDraft.objectId);
                                setContentSha256(nextDraft.contentSha256);
                                setWorkspaceIdInput(nextDraft.workspaceId);
                                setObjectVersionText(nextDraft.objectVersion);
                                setRequester(nextDraft.requester);
                                setApprovalAction(nextDraft.action);
                                setConfLabelsText(nextDraft.confLabelsText);
                                setIntegLabelsText(nextDraft.integLabelsText);
                                setApprovalResult(null);
                                setShowApprovalForm(true);
                              }}
                            />
                          ) : null}
                          <ActionButton
                            theme={theme}
                            compact
                            tone="muted"
                            icon="Copy"
                            label="复制"
                            onPress={() => {
                              void handleCopy(
                                JSON.stringify(record.input, null, 2),
                                "请求 JSON",
                              );
                            }}
                          />
                        </View>
                      </View>
                      <View
                        style={{
                          padding: 8,
                          borderRadius: 6,
                          backgroundColor: theme.colors.surface2,
                          borderWidth: 1,
                          borderColor: theme.colors.border,
                        }}
                      >
                        <Text
                          selectable
                          style={{
                            color: theme.colors.foreground,
                            fontFamily: MONOSPACE_FONT,
                            fontSize: fonts.code,
                            lineHeight: fonts.code * 1.4,
                          }}
                        >
                          {JSON.stringify(record.input, null, 2)}
                        </Text>
                      </View>
                    </View>

                    <Text
                      style={{
                        color: theme.colors.foregroundMuted,
                        fontFamily: MONOSPACE_FONT,
                        fontSize: fonts.code,
                      }}
                    >
                      req:{record.request_id} · hash:{formatShortHash(record.policy_hash, 10)}
                      {record.model_hash
                        ? ` · model:${formatShortHash(record.model_hash, 10)}`
                        : ""}{" "}
                      · {formatTimestampNs(record.ts_ns, true)}
                    </Text>
                  </View>
                ) : null}
              </Card>
            );
          })}

          {nextCursor != null ? (
            <ActionButton
              theme={theme}
              tone="muted"
              icon="RefreshCw"
              label={loadingMore ? "加载中..." : "加载更多历史记录"}
              disabled={loadingMore}
              onPress={() => {
                void loadHistory(nextCursor);
              }}
            />
          ) : null}
        </View>
      )}
    </View>
  );
}

function PolicyReadOnlyTab({
  theme,
  compact,
  dboxUrl,
  webConsoleUrl,
  workspaceId,
  navigation,
}: {
  theme: PluginTheme;
  compact: boolean;
  dboxUrl: string;
  webConsoleUrl: string;
  workspaceId: string;
  navigation?: BrowserNavigationLike;
}) {
  const fonts = resolveFontSizes(theme);
  const toast = useToast();
  const getPolicies = useRpc(grimselGetPoliciesRpc);

  const policiesQuery = useQuery({
    queryKey: grimselQueryKeys.policies(dboxUrl),
    queryFn: () => getPolicies({}),
    staleTime: 10_000,
    retry: 1,
  });

  const handleOpenConsole = async (target?: ConsoleDeepLinkTarget) => {
    try {
      const targetUrl = buildConsoleDeepLink(webConsoleUrl, target);
      await openWebConsoleUrl(targetUrl, { workspaceId, navigation });
    } catch (err) {
      toast.error(getErrorMessage(err, "打开 Web 控制台失败"));
    }
  };

  const handleCopy = async (value: string, label: string) => {
    try {
      await copyText(value);
      toast.show(`已复制${label}`, { variant: "success" });
    } catch (err) {
      toast.error(getErrorMessage(err, `复制${label}失败`));
    }
  };

  const data = policiesQuery.data;
  const policies = data?.policies ?? null;

  return (
    <View style={{ gap: 10 }}>
      <Card theme={theme} borderColor={theme.colors.accent}>
        <View style={{ flexDirection: "row", alignItems: "center", gap: 8 }}>
          <Icon name="FileCode" size={16} color={theme.colors.accent} />
          <Text
            style={{
              color: theme.colors.foreground,
              fontSize: fonts.base,
              fontWeight: "700",
              flex: 1,
            }}
          >
            策略编辑与 Panel 2 静态形式化分析
          </Text>
        </View>
        <Text
          style={{
            color: theme.colors.foregroundMuted,
            fontSize: fonts.sm,
            lineHeight: fonts.sm * 1.45,
          }}
        >
          Paseo 客户端提供只读策略核查；Monaco .dw 策略编辑、Dry-Run Diff、版本回滚及 Panel 2
          三层权限暴露矩阵分析请在完整 Grimsel Web 控制台中执行。
        </Text>
        <View
          style={{
            flexDirection: compact ? "column" : "row",
            gap: 8,
          }}
        >
          <View style={{ flex: 1 }}>
            <ActionButton
              theme={theme}
              solid
              tone="accent"
              icon="ExternalLink"
              label="打开完整控制台（策略编辑 / Diff）"
              onPress={() => {
                void handleOpenConsole({ panel: "panel1", tab: "policy" });
              }}
            />
          </View>
          <View style={{ flex: 1 }}>
            <ActionButton
              theme={theme}
              tone="muted"
              icon="Activity"
              label="打开 Web 控制台（进入 Panel 2）"
              onPress={() => {
                void handleOpenConsole({ panel: "panel2", tab: "exposure" });
              }}
            />
          </View>
        </View>
      </Card>

      {policiesQuery.isLoading && !data ? (
        <Card theme={theme}>
          <Text style={{ color: theme.colors.foregroundMuted, fontSize: fonts.sm }}>
            正在拉取线上生效策略...
          </Text>
        </Card>
      ) : policiesQuery.isError || (data && (!data.reachable || Boolean(data.error) || !data.policies)) ? (
        <AlertBanner
          theme={theme}
          tone="danger"
          title={data && data.reachable ? "拉取策略失败" : "无法连接控制面"}
          message={
            data?.error ??
            getErrorMessage(policiesQuery.error, "未能获取线上生效策略，请检查控制面状态与 Admin Token 配置")
          }
          trailing={
            <ActionButton
              theme={theme}
              compact
              tone="danger"
              icon="RefreshCw"
              label="重试"
              onPress={() => {
                void policiesQuery.refetch();
              }}
            />
          }
        />
      ) : policies ? (
        <>
          <Card theme={theme}>
            <View
              style={{
                flexDirection: "row",
                alignItems: "center",
                justifyContent: "space-between",
                gap: 8,
              }}
            >
              <Text
                style={{
                  color: theme.colors.foreground,
                  fontSize: fonts.base,
                  fontWeight: "700",
                }}
              >
                当前生效策略元数据
              </Text>
              <ActionButton
                theme={theme}
                compact
                tone="muted"
                icon="RefreshCw"
                label="刷新"
                onPress={() => {
                  void policiesQuery.refetch();
                }}
              />
            </View>

            <View style={{ flexDirection: "row", flexWrap: "wrap", gap: 8 }}>
              <MetricTile
                theme={theme}
                label="策略版本"
                value={`gen-${policies.generation}`}
                tone="accent"
              />
              <MetricTile
                theme={theme}
                label="规则数量"
                value={String(policies.rule_count)}
                subValue={policies.stable_ids ? "Stable IDs" : "非稳定 ID"}
                tone={policies.stable_ids ? "success" : "warning"}
              />
              <MetricTile
                theme={theme}
                label="Policy Hash"
                value={formatShortHash(policies.policy_hash, 12)}
              />
            </View>

            <View style={{ flexDirection: "row", alignItems: "center", gap: 8 }}>
              <Text
                numberOfLines={1}
                style={{
                  color: theme.colors.foregroundMuted,
                  fontFamily: MONOSPACE_FONT,
                  fontSize: fonts.code,
                  flex: 1,
                }}
              >
                {policies.policy_hash}
              </Text>
              <ActionButton
                theme={theme}
                compact
                tone="muted"
                icon="Copy"
                label="复制哈希"
                onPress={() => {
                  void handleCopy(policies.policy_hash, "策略哈希");
                }}
              />
            </View>
          </Card>

          <Card theme={theme}>
            <Text
              style={{
                color: theme.colors.foreground,
                fontSize: fonts.base,
                fontWeight: "700",
              }}
            >
              规则清单 ({policies.rules.length})
            </Text>
            {policies.rules.length === 0 ? (
              <Text style={{ color: theme.colors.foregroundMuted, fontSize: fonts.sm }}>
                当前策略包未列出显式规则 ID。
              </Text>
            ) : (
              <View style={{ gap: 6 }}>
                {policies.rules.map((rule) => (
                  <View
                    key={`${rule.id}-${rule.revision}`}
                    style={{
                      flexDirection: "row",
                      alignItems: "center",
                      justifyContent: "space-between",
                      paddingHorizontal: 10,
                      paddingVertical: 7,
                      borderRadius: 6,
                      backgroundColor: theme.colors.surface2,
                      borderWidth: 1,
                      borderColor: theme.colors.border,
                      gap: 8,
                    }}
                  >
                    <Text
                      numberOfLines={1}
                      style={{
                        color: theme.colors.foreground,
                        fontFamily: MONOSPACE_FONT,
                        fontSize: fonts.code,
                        flex: 1,
                      }}
                    >
                      {rule.id}
                    </Text>
                    <StatusBadge
                      theme={theme}
                      tone="muted"
                      label={`rev:${formatShortHash(rule.revision, 8)}`}
                    />
                  </View>
                ))}
              </View>
            )}
          </Card>

          <Card theme={theme}>
            <View
              style={{
                flexDirection: "row",
                alignItems: "center",
                justifyContent: "space-between",
                gap: 8,
              }}
            >
              <Text
                style={{
                  color: theme.colors.foreground,
                  fontSize: fonts.base,
                  fontWeight: "700",
                }}
              >
                只读 .dw 策略源码
              </Text>
              <ActionButton
                theme={theme}
                compact
                tone="muted"
                icon="Copy"
                label="复制源码"
                onPress={() => {
                  void handleCopy(policies.source, ".dw 策略源码");
                }}
              />
            </View>
            <ScrollView
              nestedScrollEnabled
              style={{
                maxHeight: 360,
                borderRadius: 8,
                borderWidth: 1,
                borderColor: theme.colors.border,
                backgroundColor: theme.colors.surface2,
              }}
            >
              <ScrollView
                horizontal
                nestedScrollEnabled
                contentContainerStyle={{ padding: 10 }}
              >
                <Text
                  selectable
                  style={{
                    color: theme.colors.foreground,
                    fontFamily: MONOSPACE_FONT,
                    fontSize: fonts.code,
                    lineHeight: fonts.code * 1.45,
                  }}
                >
                  {policies.source || "// (空策略源码)"}
                </Text>
              </ScrollView>
            </ScrollView>
          </Card>
        </>
      ) : null}
    </View>
  );
}

interface RuntimePanelCoreProps {
  mode: "agent" | "workspace";
  workspaceId: string;
  paseoAgentId?: string;
  theme: PluginTheme;
  compact: boolean;
  tab: PluginTab;
  navigation?: BrowserNavigationLike;
}

function RuntimePanelCore({
  mode,
  workspaceId,
  paseoAgentId,
  theme,
  compact,
  tab,
  navigation,
}: RuntimePanelCoreProps) {
  const fonts = resolveFontSizes(theme);
  const toast = useToast();
  const queryClient = useQueryClient();
  const settings = useSettings(grimselSettings);

  const [tabState, setTabState] = useTabState(
    tab,
    runtimeTabStateSchema,
    DEFAULT_RUNTIME_TAB_STATE,
  );
  const activeTab = tabState.activeTab;

  const agentMeta = useAgent(paseoAgentId ?? "", (agent) => ({
    provider: agent.provider,
    title: agent.title,
    workspaceId: agent.workspaceId,
  }));
  const workspaceName = useWorkspace(workspaceId, (ws) => ws.name);

  const { setTitle } = tab;
  useEffect(() => {
    if (mode === "agent") {
      setTitle(agentMeta?.title ? `风控: ${agentMeta.title}` : null);
    } else {
      setTitle(workspaceName ? `工作区风控: ${workspaceName}` : null);
    }
  }, [mode, agentMeta?.title, workspaceName, setTitle]);

  const [selectedAgentIdentity, setSelectedAgentIdentity] = useState<{
    readonly key: string;
    readonly agentId: string;
  } | null>(null);
  const selectedAgentKey = selectedAgentIdentity?.key ?? null;
  const selectedGrimselAgentId = selectedAgentIdentity?.agentId ?? null;
  const [confirmAction, setConfirmAction] = useState<null | {
    action: "quarantine" | "unquarantine" | "reset" | "close_task";
    agentId: string;
    taskId?: string;
  }>(null);
  const [quarantineReason, setQuarantineReason] = useState("Manual quarantine from Paseo");

  const getAgentOverview = useRpc(grimselGetAgentOverviewRpc);
  const quarantineAgent = useRpc(grimselQuarantineAgentRpc);
  const unquarantineAgent = useRpc(grimselUnquarantineAgentRpc);
  const resetAgentRisk = useRpc(grimselResetAgentRiskRpc);
  const closeTask = useRpc(grimselCloseTaskRpc);

  const dboxUrl =
    settings.status === "ready" && settings.values.dboxUrl.trim().length > 0
      ? settings.values.dboxUrl
      : DEFAULT_DBOX_URL;

  const effectiveWorkspaceId =
    mode === "agent" ? agentMeta?.workspaceId ?? workspaceId : workspaceId;

  const overviewQuery = useQuery({
    queryKey: grimselQueryKeys.agentOverview(
      dboxUrl,
      mode === "agent" ? paseoAgentId : undefined,
      effectiveWorkspaceId,
      mode === "agent" ? agentMeta?.provider : undefined,
      mode === "workspace" ? selectedGrimselAgentId : undefined,
    ),
    queryFn: () =>
      getAgentOverview({
        paseoAgentId: mode === "agent" ? paseoAgentId : undefined,
        workspaceId: effectiveWorkspaceId,
        provider: mode === "agent" ? agentMeta?.provider : undefined,
        grimselAgentId:
          mode === "workspace" && selectedGrimselAgentId
            ? selectedGrimselAgentId
            : undefined,
      }),
    refetchInterval: 10_000,
    staleTime: 4_000,
    retry: 1,
  });

  const overview = overviewQuery.data;
  const workspaceAgents = overview?.workspaceAgents ?? [];

  const focusedAgent: AgentAsset | null = useMemo(() => {
    if (mode === "agent") {
      return overview?.agent ?? null;
    }
    return resolveFocusedWorkspaceAgent({
      workspaceAgents,
      selectedAgentKey,
      fallbackAgent: overview?.agent ?? null,
    });
  }, [mode, overview?.agent, selectedAgentKey, workspaceAgents]);

  const agentWideActionScope = useMemo(
    () => describeAgentWideActionScope(focusedAgent, workspaceAgents),
    [focusedAgent, workspaceAgents],
  );

  const targetGrimselAgentId =
    focusedAgent?.agent_id ??
    (mode === "agent" ? overview?.grimselAgentId ?? undefined : selectedGrimselAgentId ?? undefined);
  const targetGroupId =
    focusedAgent?.group_id ?? overview?.group?.group_id ?? overview?.groupId ?? undefined;

  useEffect(() => {
    setConfirmAction((prev) =>
      prev && prev.agentId !== targetGrimselAgentId ? null : prev,
    );
  }, [targetGrimselAgentId]);

  const prevHealthGenRef = useRef<number | null>(null);
  const currentHealthGen = overview?.health?.generation ?? null;
  useEffect(() => {
    if (currentHealthGen === null) {
      return;
    }
    if (prevHealthGenRef.current !== null && prevHealthGenRef.current !== currentHealthGen) {
      void queryClient.invalidateQueries({ queryKey: grimselQueryKeys.allPolicies });
    }
    prevHealthGenRef.current = currentHealthGen;
  }, [currentHealthGen, queryClient]);

  const invalidateGrimselQueries = async () => {
    await Promise.all([
      queryClient.invalidateQueries({ queryKey: grimselQueryKeys.allAgentOverviews }),
      queryClient.invalidateQueries({ queryKey: grimselQueryKeys.allAssets }),
    ]);
  };

  const quarantineMutation = useMutation({
    mutationFn: (agentIdToQuarantine: string) =>
      quarantineAgent({
        agentId: agentIdToQuarantine,
        reason: quarantineReason.trim() || "Manual quarantine from Paseo",
      }),
    onSuccess: async () => {
      setConfirmAction(null);
      await invalidateGrimselQueries();
      toast.show("已隔离目标 Agent", { variant: "warning" });
    },
    onError: (err) => {
      toast.error(getErrorMessage(err, "隔离 Agent 失败"));
    },
  });

  const unquarantineMutation = useMutation({
    mutationFn: (agentIdToUnquarantine: string) =>
      unquarantineAgent({ agentId: agentIdToUnquarantine }),
    onSuccess: async () => {
      setConfirmAction(null);
      await invalidateGrimselQueries();
      toast.show("已解除目标 Agent 的手动隔离", { variant: "success" });
    },
    onError: (err) => {
      toast.error(getErrorMessage(err, "解除手动隔离失败"));
    },
  });

  const resetRiskMutation = useMutation({
    mutationFn: (agentIdToReset: string) =>
      resetAgentRisk({ agentId: agentIdToReset }),
    onSuccess: async () => {
      setConfirmAction(null);
      await invalidateGrimselQueries();
      toast.show("已重置目标 Agent 的委托风险分", { variant: "success" });
    },
    onError: (err) => {
      toast.error(getErrorMessage(err, "重置委托风险分失败"));
    },
  });

  const closeTaskMutation = useMutation({
    mutationFn: (taskIdToClose: string) => closeTask({ taskId: taskIdToClose }),
    onSuccess: async () => {
      setConfirmAction(null);
      await invalidateGrimselQueries();
      toast.show("已关闭超期任务并刷新受限状态", { variant: "success" });
    },
    onError: (err) => {
      toast.error(getErrorMessage(err, "关闭任务失败"));
    },
  });

  const webConsoleUrl =
    settings.status === "ready" && settings.values.webConsoleUrl.trim().length > 0
      ? settings.values.webConsoleUrl
      : DEFAULT_WEB_CONSOLE_URL;

  const handleOpenConsole = async () => {
    try {
      const targetUrl = buildConsoleDeepLink(webConsoleUrl);
      await openWebConsoleUrl(targetUrl, {
        workspaceId: effectiveWorkspaceId,
        navigation,
      });
    } catch (err) {
      toast.error(getErrorMessage(err, "打开 Web 控制台失败"));
    }
  };

  const handleCopyId = async (value: string, label: string) => {
    try {
      await copyText(value);
      toast.show(`已复制${label}`, { variant: "success" });
    } catch (err) {
      toast.error(getErrorMessage(err, `复制${label}失败`));
    }
  };

  const egress = computeEgressBudget(overview?.group);
  const health = overview?.health ?? null;
  const isBusy =
    quarantineMutation.isPending ||
    unquarantineMutation.isPending ||
    resetRiskMutation.isPending ||
    closeTaskMutation.isPending;
  const hasRestrictionsField = Array.isArray(focusedAgent?.restrictions);
  const activeRestrictions = focusedAgent?.restrictions ?? [];
  const hasAdminRestriction = hasRestrictionsField
    ? activeRestrictions.some((r) => r.source === "admin")
    : focusedAgent?.quarantined === true;
  const hasDelegationRisk = hasRestrictionsField
    ? activeRestrictions.some((r) => r.source === "delegation_risk")
    : (focusedAgent?.risk ?? 0) > 0;
  const taskTtlRestrictions = activeRestrictions.filter(
    (r) => r.source === "task_ttl" && typeof r.scope === "string" && r.scope.length > 0,
  );
  const pad = compact ? 12 : 16;

  if (overviewQuery.isLoading && !overview) {
    return (
      <View style={{ flex: 1, backgroundColor: theme.colors.surface0 }}>
        <Loading />
      </View>
    );
  }

  return (
    <View style={{ flex: 1, backgroundColor: theme.colors.surface0 }}>
      <View
        style={{
          paddingHorizontal: pad,
          paddingTop: 12,
          paddingBottom: 10,
          borderBottomWidth: 1,
          borderBottomColor: theme.colors.border,
          gap: 10,
        }}
      >
        <View
          style={{
            flexDirection: compact ? "column" : "row",
            alignItems: compact ? "stretch" : "center",
            justifyContent: "space-between",
            gap: 8,
          }}
        >
          <View style={{ flexDirection: "row", alignItems: "center", gap: 8, flex: 1 }}>
            <Icon
              name={focusedAgent?.quarantined ? "ShieldAlert" : "Shield"}
              size={18}
              color={
                focusedAgent?.quarantined
                  ? theme.colors.statusDanger
                  : theme.colors.accent
              }
            />
            <Text
              numberOfLines={1}
              style={{
                color: theme.colors.foreground,
                fontSize: fonts.lg,
                fontWeight: "700",
                flex: 1,
              }}
            >
              {mode === "agent" ? "Grimsel 风控面板" : "工作区风控面板"}
            </Text>
            <View style={{ flexDirection: "row", alignItems: "center", gap: 4, flexWrap: "wrap" }}>
              {health ? (
                <StatusBadge
                  theme={theme}
                  tone="accent"
                  label={`Grimsel gen-${health.generation}`}
                />
              ) : null}
              {focusedAgent ? (
                <StatusBadge
                  theme={theme}
                  tone={
                    health && focusedAgent.policy_generation !== health.generation
                      ? "warning"
                      : "muted"
                  }
                  label={`Agent gen-${focusedAgent.policy_generation}`}
                />
              ) : null}
            </View>
          </View>

          <View style={{ flexDirection: "row", gap: 6 }}>
            <ActionButton
              theme={theme}
              compact
              tone="muted"
              icon="RefreshCw"
              label="刷新"
              onPress={() => {
                void overviewQuery.refetch();
                void queryClient.invalidateQueries({ queryKey: grimselQueryKeys.allPolicies });
              }}
            />
            <ActionButton
              theme={theme}
              compact
              tone="muted"
              icon="ExternalLink"
              label="Web 控制台"
              onPress={() => {
                void handleOpenConsole();
              }}
            />
          </View>
        </View>

        <View
          style={{
            flexDirection: "row",
            gap: 6,
            padding: 3,
            borderRadius: 10,
            backgroundColor: theme.colors.surface1,
            borderWidth: 1,
            borderColor: theme.colors.border,
          }}
        >
          {(
            [
              { key: "overview", label: "状态总览", icon: "ShieldCheck" },
              { key: "audit", label: "实时审计流", icon: "Activity" },
              { key: "policy", label: "只读策略", icon: "FileCode" },
            ] as const
          ).map((item) => {
            const active = activeTab === item.key;
            return (
              <Pressable
                key={item.key}
                accessibilityRole="tab"
                accessibilityState={{ selected: active }}
                onPress={() => setTabState({ activeTab: item.key as RuntimeTabKey })}
                style={{
                  flex: 1,
                  flexDirection: "row",
                  alignItems: "center",
                  justifyContent: "center",
                  gap: 5,
                  paddingVertical: 7,
                  paddingHorizontal: 8,
                  borderRadius: 7,
                  backgroundColor: active ? theme.colors.accent : theme.colors.surface1,
                }}
              >
                <Icon
                  name={item.icon}
                  size={13}
                  color={active ? theme.colors.accentForeground : theme.colors.foregroundMuted}
                />
                <Text
                  numberOfLines={1}
                  style={{
                    color: active ? theme.colors.accentForeground : theme.colors.foreground,
                    fontSize: fonts.sm,
                    fontWeight: active ? "700" : "500",
                  }}
                >
                  {item.label}
                </Text>
              </Pressable>
            );
          })}
        </View>
      </View>

      <ScrollView
        style={{ flex: 1 }}
        contentContainerStyle={{
          padding: pad,
          gap: 12,
        }}
      >
        {overviewQuery.isError || (overview && !overview.reachable) ? (
          <AlertBanner
            theme={theme}
            tone="danger"
            icon="ShieldOff"
            title="Grimsel 控制面不可达"
            message={
              overview?.error ??
              getErrorMessage(overviewQuery.error, "请确认 dbox-server 已启动且插件配置正确")
            }
            trailing={
              <ActionButton
                theme={theme}
                compact
                tone="danger"
                icon="RefreshCw"
                label="重试"
                onPress={() => {
                  void overviewQuery.refetch();
                }}
              />
            }
          />
        ) : overview && overview.reachable && overview.error ? (
          <AlertBanner
            theme={theme}
            tone="warning"
            icon="AlertTriangle"
            title="控制面部分数据拉取失败"
            message={overview.error}
            trailing={
              <ActionButton
                theme={theme}
                compact
                tone="warning"
                icon="RefreshCw"
                label="重试"
                onPress={() => {
                  void overviewQuery.refetch();
                }}
              />
            }
          />
        ) : null}

        {health?.poisoned ? (
          <AlertBanner
            theme={theme}
            tone="danger"
            icon="AlertTriangle"
            title="POISONED 状态告警"
            message="dbox-server 报告 poisoned=true，控制面已进入高危保护模式，请立即排查控制面与策略状态。"
          />
        ) : null}

        {isHealthStorageError(health) ? (
          <AlertBanner
            theme={theme}
            tone="danger"
            icon="AlertTriangle"
            title="STORAGE ERROR 存储告警"
            message={
              getHealthErrorMessage(health) ??
              "dbox-server 报告 storage_error，审计或状态持久化存储不可用。"
            }
          />
        ) : health && !health.poisoned && isHealthUnhealthy(health) ? (
          <AlertBanner
            theme={theme}
            tone="danger"
            icon="AlertTriangle"
            title={`控制面状态异常 (${health.status})`}
            message={
              getHealthErrorMessage(health) ??
              `dbox-server 健康状态为 ${health.status}，请立即检查控制面日志。`
            }
          />
        ) : null}

        {activeTab === "overview" ? (
          <View style={{ gap: 12 }}>
            {mode === "workspace" ? (
              <Card theme={theme}>
                <View
                  style={{
                    flexDirection: "row",
                    alignItems: "center",
                    justifyContent: "space-between",
                    gap: 8,
                  }}
                >
                  <Text
                    style={{
                      color: theme.colors.foreground,
                      fontSize: fonts.base,
                      fontWeight: "700",
                    }}
                  >
                    工作区受控 Agent ({workspaceAgents.length})
                  </Text>
                  {selectedAgentIdentity ? (
                    <ActionButton
                      theme={theme}
                      compact
                      tone="muted"
                      label="查看全组审计"
                      onPress={() => setSelectedAgentIdentity(null)}
                    />
                  ) : null}
                </View>

                {workspaceAgents.length === 0 ? (
                  <Text
                    style={{
                      color: overview?.error
                        ? theme.colors.statusWarning
                        : theme.colors.foregroundMuted,
                      fontSize: fonts.sm,
                    }}
                  >
                    {overview?.error
                      ? "未能获取工作区受控 Agent 列表（控制面接口报错，请查看上方提示并重试）。"
                      : "当前工作区尚无已向 Grimsel 上报心跳的 Agent。"}
                  </Text>
                ) : (
                  <View style={{ gap: 6 }}>
                    {workspaceAgents.map((item) => {
                      const rowKey = buildAgentListKey(item);
                      const isSelected = isAgentRowSelected(item, focusedAgent, selectedAgentKey);
                      const tCount = getTaintCount(item.taints);
                      return (
                        <Pressable
                          key={rowKey}
                          accessibilityRole="button"
                          onPress={() => {
                            setSelectedAgentIdentity({ key: rowKey, agentId: item.agent_id });
                            setConfirmAction(null);
                          }}
                          style={{
                            padding: 10,
                            borderRadius: 8,
                            borderWidth: 1,
                            borderColor: isSelected
                              ? theme.colors.accent
                              : theme.colors.border,
                            backgroundColor: theme.colors.surface2,
                            gap: 6,
                          }}
                        >
                          <View
                            style={{
                              flexDirection: "row",
                              alignItems: "center",
                              justifyContent: "space-between",
                              gap: 8,
                            }}
                          >
                            <View style={{ flex: 1, gap: 2 }}>
                              <Text
                                numberOfLines={1}
                                style={{
                                  color: theme.colors.foreground,
                                  fontFamily: MONOSPACE_FONT,
                                  fontSize: fonts.code,
                                  fontWeight: "700",
                                }}
                              >
                                {item.agent_id}
                              </Text>
                              {item.instance_id ? (
                                <Text
                                  numberOfLines={1}
                                  style={{
                                    color: theme.colors.foregroundMuted,
                                    fontFamily: MONOSPACE_FONT,
                                    fontSize: fonts.code,
                                  }}
                                >
                                  instance: {item.instance_id}
                                </Text>
                              ) : null}
                            </View>
                            <StatusBadge
                              theme={theme}
                              showDot
                              tone={getAgentStatusTone(item)}
                              label={
                                item.quarantined
                                  ? "隔离中"
                                  : item.status === "online"
                                    ? "在线"
                                    : "离线"
                              }
                            />
                          </View>
                          <View style={{ flexDirection: "row", flexWrap: "wrap", gap: 6 }}>
                            <StatusBadge
                              theme={theme}
                              tone="muted"
                              label={`gen-${item.policy_generation}`}
                            />
                            <StatusBadge
                              theme={theme}
                              tone={tCount > 0 ? "warning" : "success"}
                              label={tCount > 0 ? `污点 ${tCount}` : "Clean"}
                            />
                            <StatusBadge
                              theme={theme}
                              tone={item.deny_count > 0 ? "danger" : "muted"}
                              label={`Deny ${item.deny_count}`}
                            />
                            <StatusBadge
                              theme={theme}
                              tone={item.risk > 0 ? "warning" : "muted"}
                              label={`Risk ${item.risk}`}
                            />
                          </View>
                        </Pressable>
                      );
                    })}
                  </View>
                )}
              </Card>
            ) : null}

            <Card theme={theme}>
              <View
                style={{
                  flexDirection: "row",
                  alignItems: "center",
                  justifyContent: "space-between",
                  flexWrap: "wrap",
                  gap: 8,
                }}
              >
                <Text
                  style={{
                    color: theme.colors.foreground,
                    fontSize: fonts.base,
                    fontWeight: "700",
                  }}
                >
                  沙箱实例身份与心跳
                </Text>
                <StatusBadge
                  theme={theme}
                  showDot
                  tone={
                    focusedAgent
                      ? getAgentStatusTone(focusedAgent)
                      : getProtectionStateTone(overview?.protectionState)
                  }
                  label={
                    focusedAgent?.quarantined
                      ? "隔离中 (Quarantined)"
                      : focusedAgent?.status === "online"
                        ? "在线受控"
                        : focusedAgent?.status === "offline"
                          ? "心跳离线"
                          : overview?.protectionState
                            ? getProtectionStateLabel(overview.protectionState)
                            : "未注册"
                  }
                />
              </View>

              <View style={{ gap: 6 }}>
                <View
                  style={{
                    flexDirection: "row",
                    alignItems: "center",
                    justifyContent: "space-between",
                    gap: 8,
                  }}
                >
                  <Text style={{ color: theme.colors.foregroundMuted, fontSize: fonts.sm }}>
                    Grimsel Agent ID
                  </Text>
                  <View style={{ flexDirection: "row", alignItems: "center", gap: 6, flex: 1, justifyContent: "flex-end" }}>
                    <Text
                      numberOfLines={1}
                      style={{
                        color: theme.colors.foreground,
                        fontFamily: MONOSPACE_FONT,
                        fontSize: fonts.code,
                        flexShrink: 1,
                      }}
                    >
                      {targetGrimselAgentId ?? "--"}
                    </Text>
                    {targetGrimselAgentId ? (
                      <ActionButton
                        theme={theme}
                        compact
                        tone="muted"
                        icon="Copy"
                        label="复制"
                        onPress={() => {
                          void handleCopyId(targetGrimselAgentId, "Grimsel Agent ID");
                        }}
                      />
                    ) : null}
                  </View>
                </View>

                <View
                  style={{
                    flexDirection: "row",
                    justifyContent: "space-between",
                    gap: 8,
                  }}
                >
                  <Text style={{ color: theme.colors.foregroundMuted, fontSize: fonts.sm }}>
                    策略分组 (group_id)
                  </Text>
                  <Text
                    numberOfLines={1}
                    style={{
                      color: theme.colors.foreground,
                      fontFamily: MONOSPACE_FONT,
                      fontSize: fonts.code,
                      flexShrink: 1,
                    }}
                  >
                    {targetGroupId ?? "--"}
                  </Text>
                </View>

                <View
                  style={{
                    flexDirection: "row",
                    justifyContent: "space-between",
                    gap: 8,
                  }}
                >
                  <Text style={{ color: theme.colors.foregroundMuted, fontSize: fonts.sm }}>
                    会话关联 / 模式
                  </Text>
                  <Text
                    numberOfLines={1}
                    style={{
                      color: theme.colors.foreground,
                      fontFamily: MONOSPACE_FONT,
                      fontSize: fonts.code,
                      flexShrink: 1,
                    }}
                  >
                    {focusedAgent?.conversation_id ?? overview?.conversationId ?? "--"} ·{" "}
                    {focusedAgent?.mode ?? (overview?.wrapped ? "grimsel-box" : "--")}
                  </Text>
                </View>

                <View
                  style={{
                    flexDirection: "row",
                    justifyContent: "space-between",
                    gap: 8,
                  }}
                >
                  <Text style={{ color: theme.colors.foregroundMuted, fontSize: fonts.sm }}>
                    最近心跳
                  </Text>
                  <Text style={{ color: theme.colors.foreground, fontSize: fonts.sm }}>
                    {formatRelativeNs(focusedAgent?.last_seen_ns)} (
                    {formatTimestampNs(focusedAgent?.last_seen_ns)})
                  </Text>
                </View>
              </View>

              <View style={{ flexDirection: "row", flexWrap: "wrap", gap: 8 }}>
                <MetricTile
                  theme={theme}
                  label="控制面策略版本"
                  value={health ? `gen-${health.generation}` : "--"}
                  subValue={formatShortHash(health?.policy_hash, 8)}
                  tone="accent"
                  minWidth={compact ? 110 : 120}
                />
                <MetricTile
                  theme={theme}
                  label="Agent 生效版本"
                  value={focusedAgent ? `gen-${focusedAgent.policy_generation}` : "--"}
                  subValue={
                    health && focusedAgent
                      ? focusedAgent.policy_generation === health.generation
                        ? "与控制面同步"
                        : `控制面 gen-${health.generation}`
                      : undefined
                  }
                  tone={
                    health && focusedAgent && focusedAgent.policy_generation !== health.generation
                      ? "warning"
                      : "accent"
                  }
                  minWidth={compact ? 110 : 120}
                />
                <MetricTile
                  theme={theme}
                  label="风险分 (Risk)"
                  value={String(focusedAgent?.risk ?? 0)}
                  tone={(focusedAgent?.risk ?? 0) > 0 ? "warning" : "success"}
                  minWidth={compact ? 110 : 120}
                />
                <MetricTile
                  theme={theme}
                  label="拦截次数 (Deny)"
                  value={String(focusedAgent?.deny_count ?? 0)}
                  tone={(focusedAgent?.deny_count ?? 0) > 0 ? "danger" : "success"}
                  minWidth={compact ? 110 : 120}
                />
                {overview?.group ? (
                  <MetricTile
                    theme={theme}
                    label="组在线 / 留存事件"
                    value={`${overview.group.online_agents}/${overview.group.active_agents}`}
                    subValue={`${overview.group.retained_events}/${overview.group.max_retained_events}`}
                    minWidth={compact ? 110 : 120}
                  />
                ) : null}
              </View>
            </Card>

            <Card theme={theme}>
              <Text
                style={{
                  color: theme.colors.foreground,
                  fontSize: fonts.base,
                  fontWeight: "700",
                }}
              >
                实时信息流污点标签 (IFC Taints)
              </Text>

              <View style={{ gap: 8 }}>
                <View style={{ gap: 4 }}>
                  <Text style={{ color: theme.colors.foregroundMuted, fontSize: fonts.sm }}>
                    保密性污点 (Confidentiality / conf)
                  </Text>
                  <View style={{ flexDirection: "row", flexWrap: "wrap", gap: 6 }}>
                    {focusedAgent && focusedAgent.taints.conf.length > 0 ? (
                      focusedAgent.taints.conf.map((tag) => (
                        <StatusBadge
                          key={`conf-${tag}`}
                          theme={theme}
                          tone="danger"
                          icon="ShieldAlert"
                          label={tag}
                        />
                      ))
                    ) : (
                      <StatusBadge
                        theme={theme}
                        tone="success"
                        icon="ShieldCheck"
                        label="Clean（无密级污点）"
                      />
                    )}
                  </View>
                </View>

                <View style={{ gap: 4 }}>
                  <Text style={{ color: theme.colors.foregroundMuted, fontSize: fonts.sm }}>
                    完整性污点 (Integrity / integ)
                  </Text>
                  <View style={{ flexDirection: "row", flexWrap: "wrap", gap: 6 }}>
                    {focusedAgent && focusedAgent.taints.integ.length > 0 ? (
                      focusedAgent.taints.integ.map((tag) => (
                        <StatusBadge
                          key={`integ-${tag}`}
                          theme={theme}
                          tone="warning"
                          icon="AlertTriangle"
                          label={tag}
                        />
                      ))
                    ) : (
                      <StatusBadge
                        theme={theme}
                        tone="success"
                        icon="ShieldCheck"
                        label="Trusted（无完整性污点）"
                      />
                    )}
                  </View>
                </View>
              </View>

              {overview?.taintState && overview.taintState.alerts.length > 0 ? (
                <View style={{ gap: 4, paddingTop: 6, borderTopWidth: 1, borderTopColor: theme.colors.border }}>
                  <Text
                    style={{
                      color: theme.colors.statusWarning,
                      fontSize: fonts.sm,
                      fontWeight: "700",
                    }}
                  >
                    全局污点扩散告警 ({overview.taintState.alerts.length})
                  </Text>
                  {overview.taintState.alerts.slice(0, 5).map((alertText, idx) => (
                    <Text
                      key={`taint-alert-${idx}`}
                      style={{ color: theme.colors.foregroundMuted, fontSize: fonts.sm }}
                    >
                      • {alertText}
                    </Text>
                  ))}
                </View>
              ) : null}
            </Card>

            {egress ? (
              <Card theme={theme}>
                <View
                  style={{
                    flexDirection: "row",
                    alignItems: "center",
                    justifyContent: "space-between",
                    gap: 8,
                  }}
                >
                  <Text
                    style={{
                      color: theme.colors.foreground,
                      fontSize: fonts.base,
                      fontWeight: "700",
                    }}
                  >
                    出站字节预算水位 (Egress Budget)
                  </Text>
                  <StatusBadge
                    theme={theme}
                    tone={egress.tone}
                    label={`${egress.percent}%`}
                  />
                </View>
                <ProgressBar theme={theme} percent={egress.percent} tone={egress.tone} />
                <Text style={{ color: theme.colors.foregroundMuted, fontSize: fonts.sm }}>
                  已用 {formatBytes(egress.used)} · 预留 {formatBytes(egress.reserved)} · 上限{" "}
                  {formatBytes(egress.max)}
                </Text>
              </Card>
            ) : null}

            {targetGrimselAgentId ? (
              <Card
                theme={theme}
                borderColor={
                  focusedAgent?.quarantined
                    ? theme.colors.statusDanger
                    : theme.colors.border
                }
              >
                <View
                  style={{
                    flexDirection: "row",
                    alignItems: "center",
                    justifyContent: "space-between",
                    gap: 8,
                  }}
                >
                  <Text
                    style={{
                      color: theme.colors.foreground,
                      fontSize: fonts.base,
                      fontWeight: "700",
                    }}
                  >
                    紧急处置（隔离 / 风险重置）
                  </Text>
                  <StatusBadge
                    theme={theme}
                    tone={focusedAgent?.quarantined ? "danger" : "success"}
                    label={focusedAgent?.quarantined ? "已隔离" : "正常放行"}
                  />
                </View>

                <Text style={{ color: theme.colors.foregroundMuted, fontSize: fonts.sm }}>
                  {agentWideActionScope?.scopeNotice ??
                    `作用域：按 Agent ID (${targetGrimselAgentId}) 全局生效（隔离、解除隔离与风险重置作用于该主体而非单个进程实例）。`}
                </Text>

                {activeRestrictions.length > 0 ? (
                  <View style={{ gap: 4 }}>
                    <Text style={{ color: theme.colors.foregroundMuted, fontSize: fonts.sm }}>
                      生效限制来源 ({activeRestrictions.length})
                    </Text>
                    <View style={{ flexDirection: "row", flexWrap: "wrap", gap: 6 }}>
                      {activeRestrictions.map((r, idx) => (
                        <StatusBadge
                          key={`restriction-${r.source}-${r.scope ?? idx}`}
                          theme={theme}
                          tone={r.source === "delegation_risk" ? "warning" : "danger"}
                          label={`${r.source}${r.scope ? `:${r.scope}` : ""}${
                            r.expires_at_ns
                              ? ` (至 ${formatTimestampNs(r.expires_at_ns)})`
                              : ""
                          }`}
                        />
                      ))}
                    </View>
                  </View>
                ) : null}

                {confirmAction && confirmAction.agentId === targetGrimselAgentId ? (
                  <View style={{ gap: 8 }}>
                    <Text style={{ color: theme.colors.foreground, fontSize: fonts.sm }}>
                      {confirmAction.action === "quarantine"
                        ? `确认手动隔离 ${confirmAction.agentId}？隔离后该 Agent 所有受控操作将被立即拒绝。`
                        : confirmAction.action === "unquarantine"
                          ? `确认解除 ${confirmAction.agentId} 的手动隔离？（DELETE /v1/agent/{id}/quarantine，不影响任务超期或委托风险）`
                          : confirmAction.action === "close_task"
                            ? `确认关闭超期任务 ${confirmAction.taskId ?? ""}？（POST /v1/task/{task_id}/close）`
                            : `确认重置 ${confirmAction.agentId} 的委托风险分？（POST /v1/agent/{id}/risk/reset，不会解除手动隔离）`}
                    </Text>

                    {confirmAction.action === "quarantine" ? (
                      <TextInput
                        value={quarantineReason}
                        onChangeText={setQuarantineReason}
                        placeholder="隔离原因（可选）"
                        placeholderTextColor={theme.colors.foregroundMuted}
                        style={{
                          borderWidth: 1,
                          borderColor: theme.colors.border,
                          borderRadius: 8,
                          paddingHorizontal: 10,
                          paddingVertical: 7,
                          color: theme.colors.foreground,
                          backgroundColor: theme.colors.surface2,
                          fontSize: fonts.sm,
                        }}
                      />
                    ) : null}

                    <View style={{ flexDirection: "row", gap: 8 }}>
                      <View style={{ flex: 1 }}>
                        <ActionButton
                          theme={theme}
                          solid
                          tone={
                            confirmAction.action === "quarantine"
                              ? "danger"
                              : confirmAction.action === "reset"
                                ? "warning"
                                : "success"
                          }
                          icon={
                            confirmAction.action === "quarantine"
                              ? "Lock"
                              : confirmAction.action === "reset"
                                ? "RefreshCw"
                                : "Unlock"
                          }
                          label={
                            isBusy
                              ? "执行中..."
                              : confirmAction.action === "quarantine"
                                ? "确认手动隔离"
                                : confirmAction.action === "unquarantine"
                                  ? "确认解除手动隔离"
                                  : confirmAction.action === "close_task"
                                    ? "确认关闭任务"
                                    : "确认重置风险分"
                          }
                          disabled={isBusy}
                          onPress={() => {
                            if (confirmAction.action === "quarantine") {
                              quarantineMutation.mutate(confirmAction.agentId);
                            } else if (confirmAction.action === "unquarantine") {
                              unquarantineMutation.mutate(confirmAction.agentId);
                            } else if (confirmAction.action === "close_task" && confirmAction.taskId) {
                              closeTaskMutation.mutate(confirmAction.taskId);
                            } else {
                              resetRiskMutation.mutate(confirmAction.agentId);
                            }
                          }}
                        />
                      </View>
                      <ActionButton
                        theme={theme}
                        tone="muted"
                        label="取消"
                        disabled={isBusy}
                        onPress={() => setConfirmAction(null)}
                      />
                    </View>
                  </View>
                ) : (
                  <View
                    style={{
                      flexDirection: compact ? "column" : "row",
                      flexWrap: "wrap",
                      gap: 8,
                    }}
                  >
                    {!hasAdminRestriction ? (
                      <View style={{ flex: 1 }}>
                        <ActionButton
                          theme={theme}
                          tone="danger"
                          icon="Lock"
                          label="手动隔离该 Agent"
                          disabled={!overview?.reachable || isBusy}
                          onPress={() =>
                            setConfirmAction({
                              action: "quarantine",
                              agentId: targetGrimselAgentId,
                            })
                          }
                        />
                      </View>
                    ) : (
                      <View style={{ flex: 1 }}>
                        <ActionButton
                          theme={theme}
                          tone="success"
                          icon="Unlock"
                          label="解除手动隔离"
                          disabled={!overview?.reachable || isBusy}
                          onPress={() =>
                            setConfirmAction({
                              action: "unquarantine",
                              agentId: targetGrimselAgentId,
                            })
                          }
                        />
                      </View>
                    )}
                    {hasDelegationRisk ? (
                      <View style={{ flex: 1 }}>
                        <ActionButton
                          theme={theme}
                          tone="warning"
                          icon="RefreshCw"
                          label="重置委托风险分"
                          disabled={!overview?.reachable || isBusy}
                          onPress={() =>
                            setConfirmAction({
                              action: "reset",
                              agentId: targetGrimselAgentId,
                            })
                          }
                        />
                      </View>
                    ) : null}
                    {taskTtlRestrictions.map((r) => (
                      <View key={`close-task-${r.scope}`} style={{ flex: 1 }}>
                        <ActionButton
                          theme={theme}
                          tone="accent"
                          icon="CheckCircle"
                          label={`关闭超期任务 (${r.scope})`}
                          disabled={!overview?.reachable || isBusy}
                          onPress={() =>
                            setConfirmAction({
                              action: "close_task",
                              agentId: targetGrimselAgentId,
                              taskId: r.scope ?? undefined,
                            })
                          }
                        />
                      </View>
                    ))}
                  </View>
                )}
              </Card>
            ) : null}
          </View>
        ) : null}

        {activeTab === "audit" ? (
          <AuditStreamTab
            key={dboxUrl}
            theme={theme}
            compact={compact}
            grimselAgentId={
              mode === "agent"
                ? targetGrimselAgentId
                : selectedGrimselAgentId ?? undefined
            }
            defaultRequesterAgentId={focusedAgent?.agent_id ?? targetGrimselAgentId}
            groupId={targetGroupId}
            showAgentColumn={mode === "workspace" && !selectedGrimselAgentId}
          />
        ) : null}

        {activeTab === "policy" ? (
          <PolicyReadOnlyTab
            theme={theme}
            compact={compact}
            dboxUrl={dboxUrl}
            webConsoleUrl={webConsoleUrl}
            workspaceId={effectiveWorkspaceId}
            navigation={navigation}
          />
        ) : null}
      </ScrollView>
    </View>
  );
}

export function GrimselAgentRuntimePanel({
  workspaceId,
  params,
  theme,
  layout,
  tab,
  navigation,
}: PluginAgentPanelProps) {
  return (
    <RuntimePanelCore
      mode="agent"
      workspaceId={workspaceId}
      paseoAgentId={params.agentId}
      theme={theme}
      compact={layout.compact}
      tab={tab}
      navigation={navigation}
    />
  );
}

export function GrimselWorkspaceRuntimePanel({
  workspaceId,
  theme,
  layout,
  tab,
  navigation,
}: PluginWorkspacePanelProps) {
  return (
    <RuntimePanelCore
      mode="workspace"
      workspaceId={workspaceId}
      theme={theme}
      compact={layout.compact}
      tab={tab}
      navigation={navigation}
    />
  );
}
