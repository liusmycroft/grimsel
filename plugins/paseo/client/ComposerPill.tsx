import {
  type PluginComposerPillItemProps,
  type PluginComposerPillPopoverProps,
  useAgent,
  useRpc,
  useSettings,
  useWorkspaceLayout,
} from "@getpaseo/plugin/client";
import {
  ComposerPill,
  Icon,
  ScrollView,
  useToast,
} from "@getpaseo/plugin/client/ui";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useMemo, useState } from "react";
import { Text, View } from "react-native";
import {
  grimselCloseTaskRpc,
  grimselGetAgentOverviewRpc,
  grimselQuarantineAgentRpc,
  grimselResetAgentRiskRpc,
  grimselUnquarantineAgentRpc,
} from "../shared/contracts";
import { isManagedGrimselProvider } from "../shared/identity";
import {
  type ComposerPillOverviewSnapshot,
  type ComposerPillPresentation,
  getHealthErrorMessage,
  isHealthStorageError,
  isHealthUnhealthy,
  resolveComposerPillPresentation,
} from "../shared/pillState";
import {
  DEFAULT_DBOX_URL,
  DEFAULT_WEB_CONSOLE_URL,
  grimselSettings,
} from "../shared/settings";
import {
  buildConsoleDeepLink,
  formatRelativeNs,
  formatShortHash,
  getErrorMessage,
  getProtectionStateLabel,
  getProtectionStateTone,
  getTaintCount,
  grimselQueryKeys,
  resolveFontSizes,
} from "./themeHelpers";
import {
  ActionButton,
  AlertBanner,
  Card,
  MONOSPACE_FONT,
  StatusBadge,
} from "./uiPrimitives";
import { openExternal } from "./web";

export {
  type ComposerPillOverviewSnapshot,
  type ComposerPillPresentation,
  resolveComposerPillPresentation,
};

function GrimselStatusPopover({
  agentId,
  workspaceId,
  theme,
  layout,
  close,
  openScreen,
}: PluginComposerPillPopoverProps) {
  const fonts = resolveFontSizes(theme);
  const toast = useToast();
  const queryClient = useQueryClient();
  const settings = useSettings(grimselSettings);
  const workspaceLayout = useWorkspaceLayout(workspaceId);

  const agentMeta = useAgent(agentId, (agent) => ({
    provider: agent.provider,
    workspaceId: agent.workspaceId,
    title: agent.title,
    status: agent.status,
  }));

  const effectiveWorkspaceId = agentMeta?.workspaceId ?? workspaceId;
  const dboxUrl =
    settings.status === "ready" && settings.values.dboxUrl.trim().length > 0
      ? settings.values.dboxUrl
      : DEFAULT_DBOX_URL;
  const getAgentOverview = useRpc(grimselGetAgentOverviewRpc);
  const quarantineAgent = useRpc(grimselQuarantineAgentRpc);
  const unquarantineAgent = useRpc(grimselUnquarantineAgentRpc);
  const resetAgentRisk = useRpc(grimselResetAgentRiskRpc);
  const closeTask = useRpc(grimselCloseTaskRpc);

  const [confirmMode, setConfirmMode] = useState<
    | null
    | {
        action: "quarantine" | "unquarantine" | "reset";
        agentId: string;
      }
    | {
        action: "close_task";
        agentId: string;
        taskId: string;
      }
  >(null);

  const overviewQuery = useQuery({
    queryKey: grimselQueryKeys.agentOverview(
      dboxUrl,
      agentId,
      effectiveWorkspaceId,
      agentMeta?.provider,
    ),
    queryFn: () =>
      getAgentOverview({
        paseoAgentId: agentId,
        workspaceId: effectiveWorkspaceId,
        provider: agentMeta?.provider,
      }),
    refetchInterval: 10_000,
    staleTime: 4_000,
    retry: 1,
  });

  const invalidateGrimselQueries = async () => {
    await Promise.all([
      queryClient.invalidateQueries({ queryKey: grimselQueryKeys.allAgentOverviews }),
      queryClient.invalidateQueries({ queryKey: grimselQueryKeys.allAssets }),
    ]);
  };

  const quarantineMutation = useMutation({
    mutationFn: (grimselAgentId: string) =>
      quarantineAgent({
        agentId: grimselAgentId,
        reason: "Quarantined from Paseo composer pill",
      }),
    onSuccess: async () => {
      setConfirmMode(null);
      await invalidateGrimselQueries();
      toast.show("已隔离该 Agent，后续受控调用将被阻断", { variant: "warning" });
    },
    onError: (err) => {
      toast.error(getErrorMessage(err, "隔离操作失败"));
    },
  });

  const unquarantineMutation = useMutation({
    mutationFn: (grimselAgentId: string) => unquarantineAgent({ agentId: grimselAgentId }),
    onSuccess: async () => {
      setConfirmMode(null);
      await invalidateGrimselQueries();
      toast.show("已解除该 Agent 的手动隔离", { variant: "success" });
    },
    onError: (err) => {
      toast.error(getErrorMessage(err, "解除手动隔离失败"));
    },
  });

  const resetMutation = useMutation({
    mutationFn: (grimselAgentId: string) => resetAgentRisk({ agentId: grimselAgentId }),
    onSuccess: async () => {
      setConfirmMode(null);
      await invalidateGrimselQueries();
      toast.show("已重置该 Agent 的委托风险分", { variant: "success" });
    },
    onError: (err) => {
      toast.error(getErrorMessage(err, "重置委托风险分失败"));
    },
  });

  const closeTaskMutation = useMutation({
    mutationFn: (taskId: string) => closeTask({ taskId }),
    onSuccess: async (_res, taskId) => {
      setConfirmMode(null);
      await invalidateGrimselQueries();
      toast.show(`已关闭超期任务 ${taskId}`, { variant: "success" });
    },
    onError: (err) => {
      toast.error(getErrorMessage(err, "关闭超期任务失败"));
    },
  });

  const overview = overviewQuery.data;
  const grimselAgent = overview?.agent ?? null;
  const health = overview?.health ?? null;
  const targetGrimselAgentId = grimselAgent?.agent_id ?? overview?.grimselAgentId ?? null;
  const taintCount = getTaintCount(grimselAgent?.taints);
  const controlPlaneGeneration = health?.generation ?? null;
  const agentGeneration = grimselAgent?.policy_generation ?? null;
  const webConsoleBaseUrl =
    settings.status === "ready" && settings.values.webConsoleUrl.trim().length > 0
      ? settings.values.webConsoleUrl
      : DEFAULT_WEB_CONSOLE_URL;
  const consoleUrl = useMemo(
    () => buildConsoleDeepLink(webConsoleBaseUrl),
    [webConsoleBaseUrl],
  );

  useEffect(() => {
    setConfirmMode((prev) =>
      prev && prev.agentId !== targetGrimselAgentId ? null : prev,
    );
  }, [targetGrimselAgentId]);

  const handleOpenPanel = () => {
    try {
      workspaceLayout.open(
        { panelId: "grimsel-runtime", params: { agentId } },
        { placement: { type: "explorer" }, intent: "reveal" },
      );
      close();
      return;
    } catch {
      try {
        workspaceLayout.open({ panelId: "grimsel-runtime", params: { agentId } });
        close();
        return;
      } catch {
        openScreen({ screenId: "overview", params: { agentId } });
        close();
      }
    }
  };

  const handleOpenConsole = async () => {
    try {
      await openExternal(consoleUrl);
      close();
    } catch (err) {
      toast.error(getErrorMessage(err, "无法打开完整控制台"));
    }
  };

  const isBusy =
    quarantineMutation.isPending ||
    unquarantineMutation.isPending ||
    resetMutation.isPending ||
    closeTaskMutation.isPending;
  const isQuarantined = grimselAgent?.quarantined === true;
  const hasRestrictionsField = Array.isArray(grimselAgent?.restrictions);
  const restrictions = grimselAgent?.restrictions ?? [];
  const hasAdminRestriction = hasRestrictionsField
    ? restrictions.some((r) => r.source === "admin")
    : isQuarantined;
  const taskTtlRestrictions = restrictions.filter((r) => r.source === "task_ttl");
  const hasDelegationRisk = hasRestrictionsField
    ? restrictions.some((r) => r.source === "delegation_risk")
    : (grimselAgent?.risk ?? 0) > 0;
  const protectionState = overview?.protectionState ?? "starting";
  const pad = layout.compact ? 12 : 14;

  return (
    <View
      style={{
        flex: 1,
        minHeight: 0,
        backgroundColor: theme.colors.surface0,
      }}
    >
      <View
        style={{
          flexDirection: "row",
          alignItems: "center",
          justifyContent: "space-between",
          paddingHorizontal: pad,
          paddingTop: 12,
          paddingBottom: 10,
          borderBottomWidth: 1,
          borderBottomColor: theme.colors.border,
          gap: 8,
        }}
      >
        <View style={{ flexDirection: "row", alignItems: "center", gap: 8, flex: 1 }}>
          <Icon
            name={isQuarantined ? "ShieldAlert" : "Shield"}
            size={16}
            color={
              isQuarantined || protectionState === "failed"
                ? theme.colors.statusDanger
                : theme.colors.accent
            }
          />
          <Text
            numberOfLines={1}
            style={{
              color: theme.colors.foreground,
              fontSize: fonts.base,
              fontWeight: "700",
              flex: 1,
            }}
          >
            Grimsel 运行态
          </Text>
        </View>
        <View style={{ flexDirection: "row", alignItems: "center", gap: 4, flexWrap: "wrap" }}>
          {controlPlaneGeneration != null ? (
            <StatusBadge theme={theme} label={`Grimsel gen-${controlPlaneGeneration}`} tone="accent" />
          ) : null}
          {agentGeneration != null ? (
            <StatusBadge
              theme={theme}
              label={`Agent gen-${agentGeneration}`}
              tone={
                controlPlaneGeneration != null && agentGeneration !== controlPlaneGeneration
                  ? "warning"
                  : "muted"
              }
            />
          ) : null}
        </View>
      </View>

      <ScrollView
        style={{ flex: 1 }}
        contentContainerStyle={{
          padding: pad,
          gap: 10,
        }}
      >
        {overview?.launchError ? (
          <AlertBanner
            theme={theme}
            tone="danger"
            title="Grimsel Box 启动失败"
            message={overview.launchError}
            icon="ShieldOff"
          />
        ) : null}

        {overviewQuery.isError || (overview && !overview.reachable) ? (
          <AlertBanner
            theme={theme}
            tone="danger"
            title="Grimsel 不可达"
            message={
              overview?.error ??
              getErrorMessage(overviewQuery.error, "无法连接 dbox-server，请检查插件设置")
            }
            icon="ShieldOff"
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
            title="控制面数据拉取异常"
            message={overview.error}
            icon="AlertTriangle"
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
            title="控制面处于 POISONED 状态"
            message="dbox-server 策略引擎或状态处于保护锁定态，请立即检查控制面日志。"
            icon="AlertTriangle"
          />
        ) : null}

        {isHealthStorageError(health) ? (
          <AlertBanner
            theme={theme}
            tone="danger"
            title="控制面存储异常 (storage_error)"
            message={
              getHealthErrorMessage(health) ??
              "dbox-server 报告 storage_error，持久化存储不可用。"
            }
            icon="AlertTriangle"
          />
        ) : health && !health.poisoned && isHealthUnhealthy(health) ? (
          <AlertBanner
            theme={theme}
            tone="danger"
            title={`控制面状态异常 (${health.status})`}
            message={
              getHealthErrorMessage(health) ??
              `dbox-server 健康状态为 ${health.status}，请立即检查控制面日志。`
            }
            icon="AlertTriangle"
          />
        ) : null}

        <Card theme={theme} padding={10}>
          <View
            style={{
              flexDirection: "row",
              alignItems: "center",
              justifyContent: "space-between",
              flexWrap: "wrap",
              gap: 6,
            }}
          >
            <StatusBadge
              theme={theme}
              showDot
              tone={getProtectionStateTone(protectionState)}
              label={getProtectionStateLabel(protectionState)}
            />
            <StatusBadge
              theme={theme}
              tone={
                !grimselAgent
                  ? "muted"
                  : taintCount > 0
                    ? "warning"
                    : grimselAgent.status === "offline"
                      ? "muted"
                      : "success"
              }
              label={
                !grimselAgent
                  ? "污点未知"
                  : taintCount > 0
                    ? `污点 ${taintCount}`
                    : grimselAgent.status === "offline"
                      ? "离线（历史无污点）"
                      : "Clean"
              }
            />
            <StatusBadge
              theme={theme}
              tone={(grimselAgent?.deny_count ?? 0) > 0 ? "danger" : "muted"}
              label={`Deny ${grimselAgent?.deny_count ?? 0}`}
            />
          </View>

          {restrictions.length > 0 ? (
            <View style={{ flexDirection: "row", flexWrap: "wrap", gap: 4 }}>
              {restrictions.map((r, idx) => (
                <StatusBadge
                  key={`${r.source}-${r.scope ?? idx}`}
                  theme={theme}
                  tone={r.source === "admin" ? "danger" : "warning"}
                  label={
                    r.source === "admin"
                      ? "管理员隔离"
                      : r.source === "task_ttl"
                        ? `任务超期${r.scope ? `:${r.scope}` : ""}`
                        : "委托风险"
                  }
                />
              ))}
            </View>
          ) : null}

          {overview?.protectionReason ? (
            <Text style={{ color: theme.colors.foregroundMuted, fontSize: fonts.sm }}>
              {overview.protectionReason}
            </Text>
          ) : null}

          <View style={{ gap: 4 }}>
            <Text
              numberOfLines={1}
              style={{
                color: theme.colors.foregroundMuted,
                fontSize: fonts.sm,
              }}
            >
              Agent ID:{" "}
              <Text
                style={{
                  color: theme.colors.foreground,
                  fontFamily: MONOSPACE_FONT,
                  fontSize: fonts.code,
                }}
              >
                {targetGrimselAgentId ?? "--"}
              </Text>
            </Text>
            <Text
              numberOfLines={1}
              style={{
                color: theme.colors.foregroundMuted,
                fontSize: fonts.sm,
              }}
            >
              分组:{" "}
              <Text
                style={{
                  color: theme.colors.foreground,
                  fontFamily: MONOSPACE_FONT,
                  fontSize: fonts.code,
                }}
              >
                {grimselAgent?.group_id ?? overview?.groupId ?? "--"}
              </Text>
            </Text>
            <Text
              numberOfLines={1}
              style={{
                color: theme.colors.foregroundMuted,
                fontSize: fonts.sm,
              }}
            >
              风险分: {grimselAgent?.risk ?? 0} · 心跳:{" "}
              {formatRelativeNs(grimselAgent?.last_seen_ns)} · 哈希:{" "}
              {formatShortHash(health?.policy_hash, 8)}
            </Text>
          </View>

          {taintCount > 0 && grimselAgent ? (
            <View style={{ flexDirection: "row", flexWrap: "wrap", gap: 4 }}>
              {grimselAgent.taints.conf.map((label) => (
                <StatusBadge
                  key={`c-${label}`}
                  theme={theme}
                  tone="danger"
                  label={`conf:${label}`}
                />
              ))}
              {grimselAgent.taints.integ.map((label) => (
                <StatusBadge
                  key={`i-${label}`}
                  theme={theme}
                  tone="warning"
                  label={`integ:${label}`}
                />
              ))}
            </View>
          ) : null}
        </Card>

        {confirmMode && targetGrimselAgentId && confirmMode.agentId === targetGrimselAgentId ? (
          <Card
            theme={theme}
            padding={10}
            borderColor={
              confirmMode.action === "quarantine"
                ? theme.colors.statusDanger
                : confirmMode.action === "close_task"
                  ? theme.colors.statusWarning
                  : theme.colors.statusSuccess
            }
          >
            <Text
              style={{
                color: theme.colors.foreground,
                fontSize: fonts.sm,
                fontWeight: "600",
              }}
            >
              {confirmMode.action === "quarantine"
                ? `确认手动隔离 ${confirmMode.agentId}？`
                : confirmMode.action === "unquarantine"
                  ? `确认解除 ${confirmMode.agentId} 的手动隔离？`
                  : confirmMode.action === "close_task"
                    ? `确认关闭超期任务 ${confirmMode.taskId}？`
                    : `确认重置 ${confirmMode.agentId} 的委托风险分？`}
            </Text>
            <Text
              style={{
                color: theme.colors.foregroundMuted,
                fontSize: fonts.sm,
              }}
            >
              {confirmMode.action === "quarantine"
                ? "隔离后该沙箱 Agent 后续受控工具调用将被 Grimsel 立即拦截。"
                : confirmMode.action === "unquarantine"
                  ? "将调用 DELETE /v1/agent/{id}/quarantine 解除人工隔离（不影响任务超期或委托风险限制）。"
                  : confirmMode.action === "close_task"
                    ? `将调用 POST /v1/task/${confirmMode.taskId}/close 关闭该超期任务并释放对应的 task_ttl 限制。`
                    : "将调用 POST /v1/agent/{id}/risk/reset 归零委托风险分（不会解除手动隔离）。"}
            </Text>
            <View style={{ flexDirection: "row", gap: 8 }}>
              <View style={{ flex: 1 }}>
                <ActionButton
                  theme={theme}
                  compact
                  solid
                  tone={
                    confirmMode.action === "quarantine"
                      ? "danger"
                      : confirmMode.action === "close_task"
                        ? "warning"
                        : "success"
                  }
                  label={
                    isBusy
                      ? "提交中..."
                      : confirmMode.action === "quarantine"
                        ? "确认隔离"
                        : confirmMode.action === "unquarantine"
                          ? "确认解除手动隔离"
                          : confirmMode.action === "close_task"
                            ? "确认关闭任务"
                            : "确认重置风险分"
                  }
                  disabled={isBusy}
                  onPress={() => {
                    if (confirmMode.action === "quarantine") {
                      quarantineMutation.mutate(confirmMode.agentId);
                    } else if (confirmMode.action === "unquarantine") {
                      unquarantineMutation.mutate(confirmMode.agentId);
                    } else if (confirmMode.action === "close_task") {
                      closeTaskMutation.mutate(confirmMode.taskId);
                    } else {
                      resetMutation.mutate(confirmMode.agentId);
                    }
                  }}
                />
              </View>
              <ActionButton
                theme={theme}
                compact
                tone="muted"
                label="取消"
                disabled={isBusy}
                onPress={() => setConfirmMode(null)}
              />
            </View>
          </Card>
        ) : null}

        <View style={{ gap: 8 }}>
          <ActionButton
            theme={theme}
            solid
            tone="accent"
            icon="Shield"
            label="打开风控面板"
            onPress={handleOpenPanel}
          />
          <ActionButton
            theme={theme}
            tone={hasAdminRestriction ? "success" : "danger"}
            icon={hasAdminRestriction ? "Unlock" : "Lock"}
            label={hasAdminRestriction ? "解除手动隔离" : "一键手动隔离 Agent"}
            disabled={!targetGrimselAgentId || !overview?.reachable || isBusy}
            onPress={() => {
              if (!targetGrimselAgentId) return;
              setConfirmMode({
                action: hasAdminRestriction ? "unquarantine" : "quarantine",
                agentId: targetGrimselAgentId,
              });
            }}
          />
          {hasDelegationRisk ? (
            <ActionButton
              theme={theme}
              tone="warning"
              icon="RefreshCw"
              label="重置委托风险分"
              disabled={!targetGrimselAgentId || !overview?.reachable || isBusy}
              onPress={() => {
                if (!targetGrimselAgentId) return;
                setConfirmMode({
                  action: "reset",
                  agentId: targetGrimselAgentId,
                });
              }}
            />
          ) : null}
          {taskTtlRestrictions.map((ttl, idx) => {
            const taskId = ttl.scope?.trim() || "";
            return (
              <ActionButton
                key={`close-task-${taskId || idx}`}
                theme={theme}
                tone="warning"
                icon="Clock"
                label={taskId ? `关闭超期任务 (${taskId})` : "关闭超期任务"}
                disabled={!targetGrimselAgentId || !taskId || !overview?.reachable || isBusy}
                onPress={() => {
                  if (!targetGrimselAgentId || !taskId) return;
                  setConfirmMode({
                    action: "close_task",
                    agentId: targetGrimselAgentId,
                    taskId,
                  });
                }}
              />
            );
          })}
          <ActionButton
            theme={theme}
            tone="muted"
            icon="ExternalLink"
            label="在浏览器打开完整控制台"
            onPress={() => {
              void handleOpenConsole();
            }}
          />
        </View>
      </ScrollView>
    </View>
  );
}

export function GrimselComposerPill({
  agentId,
  workspaceId,
  openPopover,
}: PluginComposerPillItemProps) {
  const settings = useSettings(grimselSettings);
  const dboxUrl =
    settings.status === "ready" && settings.values.dboxUrl.trim().length > 0
      ? settings.values.dboxUrl
      : DEFAULT_DBOX_URL;

  const agentMeta = useAgent(agentId, (agent) => ({
    provider: agent.provider,
    workspaceId: agent.workspaceId,
    title: agent.title,
    status: agent.status,
    grimselAgentId:
      typeof agent.metadata?.["grimsel.agentId"] === "string"
        ? agent.metadata["grimsel.agentId"]
        : null,
  }));

  const isManagedProvider = isManagedGrimselProvider(agentMeta?.provider);
  const hasTaggedGrimselSession = Boolean(agentMeta?.grimselAgentId);
  const legacyWrapEnabled =
    settings.status === "ready" &&
    (settings.values.wrapAllLegacyProviders === true ||
      settings.values.wrapAgents === true);

  // Zero-overhead for ordinary Paseo agents: only poll Grimsel when the agent uses a
  // managed `grimsel-*` provider, was explicitly tagged with a Grimsel session, or legacy wrap is on.
  const shouldQueryGrimsel =
    Boolean(agentMeta) &&
    (isManagedProvider || hasTaggedGrimselSession || legacyWrapEnabled);

  const effectiveWorkspaceId = agentMeta?.workspaceId ?? workspaceId;
  const getAgentOverview = useRpc(grimselGetAgentOverviewRpc);

  const overviewQuery = useQuery({
    queryKey: grimselQueryKeys.agentOverview(
      dboxUrl,
      agentId,
      effectiveWorkspaceId,
      agentMeta?.provider,
    ),
    queryFn: () =>
      getAgentOverview({
        paseoAgentId: agentId,
        workspaceId: effectiveWorkspaceId,
        provider: agentMeta?.provider,
      }),
    enabled: shouldQueryGrimsel,
    refetchInterval: 10_000,
    staleTime: 5_000,
    retry: 1,
  });

  const pill = useMemo(() => {
    if (!agentMeta || !shouldQueryGrimsel) {
      return null;
    }
    return resolveComposerPillPresentation({
      provider: agentMeta.provider,
      agentStatus: agentMeta.status,
      isLoading: overviewQuery.isLoading,
      isError: overviewQuery.isError,
      overview: overviewQuery.data ?? null,
    });
  }, [
    agentMeta,
    shouldQueryGrimsel,
    overviewQuery.data,
    overviewQuery.isError,
    overviewQuery.isLoading,
  ]);

  if (!pill) {
    return null;
  }

  return (
    <ComposerPill
      icon={pill.icon}
      label={pill.label}
      title={pill.title}
      onPress={() => openPopover(GrimselStatusPopover)}
    />
  );
}
