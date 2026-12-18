import {
  type PluginScreenProps,
  type PluginSidebarItemProps,
  useAgents,
  useRpc,
  useSettings,
  useWorkspaces,
} from "@getpaseo/plugin/client";
import {
  Icon,
  Loading,
  ScrollView,
  SidebarRow,
  TextInput,
  useToast,
} from "@getpaseo/plugin/client/ui";
import { useQuery } from "@tanstack/react-query";
import { useMemo, useState } from "react";
import { Pressable, Text, View } from "react-native";
import { type AgentAsset, grimselListAssetsRpc } from "../shared/contracts";
import { MAX_GRIMSEL_ID_LENGTH, sanitizeGrimselSegment } from "../shared/identity";
import {
  buildAgentListKey,
  getHealthErrorMessage,
  isHealthStorageError,
  isHealthUnhealthy,
} from "../shared/pillState";
import {
  DEFAULT_DBOX_URL,
  DEFAULT_WEB_CONSOLE_URL,
  grimselSettings,
} from "../shared/settings";
import {
  buildConsoleDeepLink,
  computeEgressBudget,
  formatBytes,
  formatRelativeNs,
  formatShortHash,
  getAgentStatusTone,
  getErrorMessage,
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

type AgentFilterMode = "all" | "online" | "tainted" | "quarantined" | "paseo";

export function GrimselSidebarItem({
  currentScreen,
  openScreen,
}: PluginSidebarItemProps) {
  return (
    <SidebarRow
      icon="Shield"
      active={currentScreen?.screenId === "overview"}
      onPress={() => openScreen({ screenId: "overview" })}
    />
  );
}

export function GrimselOverviewScreen({
  theme,
  layout,
  navigation,
  params,
}: PluginScreenProps) {
  const fonts = resolveFontSizes(theme);
  const toast = useToast();
  const settings = useSettings(grimselSettings);
  const listAssets = useRpc(grimselListAssetsRpc);
  const paseoAgents = useAgents();
  const paseoWorkspaces = useWorkspaces();

  const [searchText, setSearchText] = useState(params.agentId ?? "");
  const [filterMode, setFilterMode] = useState<AgentFilterMode>("all");
  const [selectedGroupId, setSelectedGroupId] = useState<string | null>(null);

  const dboxUrl =
    settings.status === "ready" && settings.values.dboxUrl.trim().length > 0
      ? settings.values.dboxUrl
      : DEFAULT_DBOX_URL;

  const assetsQuery = useQuery({
    queryKey: grimselQueryKeys.assets(dboxUrl, undefined, undefined),
    queryFn: () => listAssets({}),
    refetchInterval: 15_000,
    staleTime: 5_000,
    retry: 1,
  });

  const paseoAgentLookup = useMemo(() => {
    const exact = new Map<string, string>();
    const bySanitizedSuffix: Array<{ suffix: string; id: string }> = [];
    for (const ref of paseoAgents) {
      exact.set(ref.id, ref.id);
      const sanitized = sanitizeGrimselSegment(ref.id, "unknown", MAX_GRIMSEL_ID_LENGTH);
      bySanitizedSuffix.push({ suffix: `-${sanitized}`, id: ref.id });
    }
    return { exact, bySanitizedSuffix };
  }, [paseoAgents]);

  const paseoWorkspaceLookup = useMemo(() => {
    const byConversation = new Map<string, string>();
    const byGroup = new Map<string, string>();
    const exact = new Map<string, string>();
    for (const ref of paseoWorkspaces) {
      exact.set(ref.id, ref.id);
      byConversation.set(
        sanitizeGrimselSegment(ref.id, "workspace", MAX_GRIMSEL_ID_LENGTH),
        ref.id,
      );
      const groupPrefix = "paseo-ws-";
      const remaining = Math.max(1, MAX_GRIMSEL_ID_LENGTH - groupPrefix.length);
      byGroup.set(
        `${groupPrefix}${sanitizeGrimselSegment(ref.id, "default", remaining)}`,
        ref.id,
      );
    }
    return { exact, byConversation, byGroup };
  }, [paseoWorkspaces]);

  const resolvePaseoAgentId = (asset: AgentAsset): string | null => {
    const labelAgent = asset.labels?.paseo_agent_id;
    if (labelAgent && paseoAgentLookup.exact.has(labelAgent)) {
      return labelAgent;
    }
    if (paseoAgentLookup.exact.has(asset.agent_id)) {
      return asset.agent_id;
    }
    for (const candidate of paseoAgentLookup.bySanitizedSuffix) {
      if (asset.agent_id.endsWith(candidate.suffix)) {
        return candidate.id;
      }
    }
    return null;
  };

  const resolvePaseoWorkspaceId = (asset: AgentAsset): string | null => {
    const labelWs = asset.labels?.paseo_workspace_id;
    if (labelWs && paseoWorkspaceLookup.exact.has(labelWs)) {
      return labelWs;
    }
    if (asset.conversation_id) {
      const matched = paseoWorkspaceLookup.byConversation.get(asset.conversation_id);
      if (matched) return matched;
    }
    const groupMatched = paseoWorkspaceLookup.byGroup.get(asset.group_id);
    if (groupMatched) return groupMatched;
    return null;
  };

  const data = assetsQuery.data;
  const health = data?.health ?? null;
  const agents = data?.agents ?? [];
  const groups = data?.groups ?? [];
  const taintState = data?.taintState ?? null;

  const stats = useMemo(() => {
    let online = 0;
    let tainted = 0;
    let quarantined = 0;
    let totalDenies = 0;
    for (const agent of agents) {
      if (agent.status === "online") online += 1;
      if (getTaintCount(agent.taints) > 0) tainted += 1;
      if (agent.quarantined) quarantined += 1;
      totalDenies += agent.deny_count;
    }
    return {
      total: agents.length,
      online,
      tainted,
      quarantined,
      totalDenies,
    };
  }, [agents]);

  const filteredAgents = useMemo(() => {
    const needle = searchText.trim().toLowerCase();
    return agents.filter((agent) => {
      if (selectedGroupId && agent.group_id !== selectedGroupId) {
        return false;
      }
      if (filterMode === "online" && agent.status !== "online") return false;
      if (filterMode === "tainted" && getTaintCount(agent.taints) === 0) return false;
      if (filterMode === "quarantined" && !agent.quarantined) return false;
      if (filterMode === "paseo" && !agent.agent_id.startsWith("paseo-")) return false;
      if (needle.length > 0) {
        const haystack = [
          agent.agent_id,
          agent.group_id,
          agent.conversation_id ?? "",
          agent.mode,
          agent.host ?? "",
        ]
          .join(" ")
          .toLowerCase();
        return haystack.includes(needle);
      }
      return true;
    });
  }, [agents, filterMode, searchText, selectedGroupId]);

  const webConsoleUrl =
    settings.status === "ready" && settings.values.webConsoleUrl.trim().length > 0
      ? settings.values.webConsoleUrl
      : DEFAULT_WEB_CONSOLE_URL;

  const handleOpenConsole = async (
    options?: {
      workspaceId?: string | null;
    },
  ) => {
    try {
      const targetUrl = buildConsoleDeepLink(webConsoleUrl);
      await openWebConsoleUrl(targetUrl, {
        workspaceId: options?.workspaceId ?? undefined,
        navigation,
      });
    } catch (err) {
      toast.error(getErrorMessage(err, "打开 Web 控制台失败"));
    }
  };

  if (assetsQuery.isLoading && !data) {
    return (
      <View style={{ flex: 1, backgroundColor: theme.colors.surface0 }}>
        <Loading />
      </View>
    );
  }

  const pad = layout.compact ? 14 : 20;

  return (
    <ScrollView
      style={{ flex: 1, backgroundColor: theme.colors.surface0 }}
      contentContainerStyle={{ padding: pad, gap: 14 }}
    >
      <View
        style={{
          flexDirection: layout.compact ? "column" : "row",
          alignItems: layout.compact ? "stretch" : "center",
          justifyContent: "space-between",
          gap: 10,
        }}
      >
        <View style={{ flexDirection: "row", alignItems: "center", gap: 10, flex: 1 }}>
          <Icon name="Shield" size={22} color={theme.colors.accent} />
          <View style={{ flex: 1, gap: 2 }}>
            <Text
              style={{
                color: theme.colors.foreground,
                fontSize: fonts.xl,
                fontWeight: "700",
              }}
            >
              Grimsel 全局安全总览
            </Text>
            <Text style={{ color: theme.colors.foregroundMuted, fontSize: fonts.sm }}>
              统一观测所有受控沙箱 Agent、策略分组配额与控制面健康状态
            </Text>
          </View>
        </View>

        <View style={{ flexDirection: "row", flexWrap: "wrap", gap: 8 }}>
          <ActionButton
            theme={theme}
            compact={layout.compact}
            tone="muted"
            icon="RefreshCw"
            label={assetsQuery.isFetching ? "刷新中..." : "刷新"}
            disabled={assetsQuery.isFetching}
            onPress={() => {
              void assetsQuery.refetch();
            }}
          />
          <ActionButton
            theme={theme}
            compact={layout.compact}
            solid
            tone="accent"
            icon="ExternalLink"
            label="打开完整 Web 控制台"
            onPress={() => {
              void handleOpenConsole();
            }}
          />
        </View>
      </View>

      {assetsQuery.isError || (data && !data.reachable) ? (
        <AlertBanner
          theme={theme}
          tone="danger"
          icon="ShieldOff"
          title="dbox-server 控制面不可达"
          message={
            data?.error ??
            getErrorMessage(assetsQuery.error, "无法连接 Grimsel，请检查 Settings > Grimsel 配置")
          }
          trailing={
            <ActionButton
              theme={theme}
              compact
              tone="danger"
              icon="RefreshCw"
              label="重试"
              onPress={() => {
                void assetsQuery.refetch();
              }}
            />
          }
        />
      ) : data && data.reachable && data.error ? (
        <AlertBanner
          theme={theme}
          tone="warning"
          icon="AlertTriangle"
          title="控制面部分数据拉取失败"
          message={data.error}
          trailing={
            <ActionButton
              theme={theme}
              compact
              tone="warning"
              icon="RefreshCw"
              label="重试"
              onPress={() => {
                void assetsQuery.refetch();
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
          title="CRITICAL: dbox-server 处于 POISONED 状态"
          message="控制面策略状态已标记为 poisoned，可能拒绝或降级决策。请立即检查 dbox-server 进程与存储完整性。"
        />
      ) : null}

      {isHealthStorageError(health) ? (
        <AlertBanner
          theme={theme}
          tone="danger"
          icon="AlertTriangle"
          title="STORAGE ERROR: 审计/状态存储异常"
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

      {health && !isHealthUnhealthy(health) ? (
        <AlertBanner
          theme={theme}
          tone="success"
          icon="ShieldCheck"
          title={`dbox-server 运行正常 (${health.status})`}
          message={`当前策略 gen-${health.generation} · 哈希 ${formatShortHash(health.policy_hash, 12)}${health.model_hash ? ` · 模型 ${formatShortHash(health.model_hash, 12)}` : ""} · 留存审计事件 ${health.retained_events} 条 (保留期 ${health.retention_secs}s)`}
        />
      ) : null}

      <View style={{ flexDirection: "row", flexWrap: "wrap", gap: 8 }}>
        <MetricTile
          theme={theme}
          label="受控 Agent"
          value={String(stats.total)}
          subValue={`在线 ${stats.online}`}
          tone="accent"
        />
        <MetricTile
          theme={theme}
          label="污点 Agent"
          value={String(stats.tainted)}
          subValue={
            taintState ? `全局扩散 ${taintState.taint_spread}` : undefined
          }
          tone={stats.tainted > 0 ? "warning" : "success"}
        />
        <MetricTile
          theme={theme}
          label="隔离中"
          value={String(stats.quarantined)}
          tone={stats.quarantined > 0 ? "danger" : "success"}
        />
        <MetricTile
          theme={theme}
          label="累计 Deny"
          value={String(stats.totalDenies)}
          tone={stats.totalDenies > 0 ? "danger" : "muted"}
        />
      </View>

      {taintState && taintState.alerts.length > 0 ? (
        <AlertBanner
          theme={theme}
          tone="warning"
          icon="ShieldAlert"
          title={`信息流污点告警 (${taintState.alerts.length})`}
          message={taintState.alerts.slice(0, 4).join(" | ")}
        />
      ) : null}

      <View style={{ gap: 8 }}>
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
              fontSize: fonts.lg,
              fontWeight: "700",
            }}
          >
            策略分组配额 ({groups.length})
          </Text>
          {selectedGroupId ? (
            <ActionButton
              theme={theme}
              compact
              tone="muted"
              icon="X"
              label={`清除分组筛选: ${selectedGroupId}`}
              onPress={() => setSelectedGroupId(null)}
            />
          ) : null}
        </View>

        {groups.length === 0 ? (
          <Card theme={theme}>
            <Text
              style={{
                color: data?.error
                  ? theme.colors.statusWarning
                  : theme.colors.foregroundMuted,
                fontSize: fonts.sm,
              }}
            >
              {data?.error
                ? "未能获取策略分组数据（控制面接口返回错误，请查看上方提示并重试）。"
                : "暂无活跃策略分组。"}
            </Text>
          </Card>
        ) : (
          <View style={{ flexDirection: "row", flexWrap: "wrap", gap: 10 }}>
            {groups.map((group) => {
              const isSelected = selectedGroupId === group.group_id;
              const eventPct =
                group.max_retained_events > 0
                  ? Math.min(
                      100,
                      Math.round(
                        (group.retained_events / group.max_retained_events) * 100,
                      ),
                    )
                  : 0;
              const eventTone =
                eventPct >= 90 ? "danger" : eventPct >= 75 ? "warning" : "accent";
              const egress = computeEgressBudget(group);

              return (
                <Pressable
                  key={group.group_id}
                  accessibilityRole="button"
                  onPress={() =>
                    setSelectedGroupId((prev) =>
                      prev === group.group_id ? null : group.group_id,
                    )
                  }
                  style={{
                    flexGrow: 1,
                    flexBasis: layout.compact ? 260 : 300,
                    padding: 12,
                    borderRadius: 10,
                    borderWidth: 1,
                    borderColor: isSelected
                      ? theme.colors.accent
                      : theme.colors.border,
                    backgroundColor: theme.colors.surface1,
                    gap: 8,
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
                      numberOfLines={1}
                      style={{
                        color: theme.colors.foreground,
                        fontFamily: MONOSPACE_FONT,
                        fontSize: fonts.code,
                        fontWeight: "700",
                        flex: 1,
                      }}
                    >
                      {group.group_id}
                    </Text>
                    <StatusBadge
                      theme={theme}
                      tone={group.online_agents > 0 ? "success" : "muted"}
                      label={`在线 ${group.online_agents}/${group.active_agents}`}
                    />
                  </View>

                  <View style={{ gap: 4 }}>
                    <View
                      style={{
                        flexDirection: "row",
                        justifyContent: "space-between",
                      }}
                    >
                      <Text
                        style={{
                          color: theme.colors.foregroundMuted,
                          fontSize: fonts.sm,
                        }}
                      >
                        事件留存配额
                      </Text>
                      <Text
                        style={{
                          color: theme.colors.foreground,
                          fontSize: fonts.sm,
                        }}
                      >
                        {group.retained_events} / {group.max_retained_events} ({eventPct}%)
                      </Text>
                    </View>
                    <ProgressBar theme={theme} percent={eventPct} tone={eventTone} />
                    <Text
                      style={{
                        color: theme.colors.foregroundMuted,
                        fontSize: fonts.sm,
                      }}
                    >
                      存储占用: {formatBytes(group.retained_bytes)} /{" "}
                      {formatBytes(group.max_retained_bytes)}
                    </Text>
                  </View>

                  {egress ? (
                    <View style={{ gap: 4 }}>
                      <View
                        style={{
                          flexDirection: "row",
                          justifyContent: "space-between",
                        }}
                      >
                        <Text
                          style={{
                            color: theme.colors.foregroundMuted,
                            fontSize: fonts.sm,
                          }}
                        >
                          出站字节预算
                        </Text>
                        <Text
                          style={{
                            color: theme.colors.foreground,
                            fontSize: fonts.sm,
                          }}
                        >
                          {formatBytes(egress.used)} / {formatBytes(egress.max)} (
                          {egress.percent}%)
                        </Text>
                      </View>
                      <ProgressBar
                        theme={theme}
                        percent={egress.percent}
                        tone={egress.tone}
                      />
                    </View>
                  ) : null}
                </Pressable>
              );
            })}
          </View>
        )}
      </View>

      <View style={{ gap: 10 }}>
        <Text
          style={{
            color: theme.colors.foreground,
            fontSize: fonts.lg,
            fontWeight: "700",
          }}
        >
          受控 Agent 资产清单 ({filteredAgents.length}/{agents.length})
        </Text>

        <Card theme={theme} padding={10}>
          <View style={{ flexDirection: "row", alignItems: "center", gap: 6 }}>
            <View style={{ flex: 1 }}>
              <TextInput
                value={searchText}
                onChangeText={setSearchText}
                placeholder="搜索 agent_id、group_id、conversation_id 或 host..."
                placeholderTextColor={theme.colors.foregroundMuted}
                autoCapitalize="none"
                autoCorrect={false}
                style={{
                  borderWidth: 1,
                  borderColor: theme.colors.border,
                  borderRadius: 8,
                  paddingHorizontal: 10,
                  paddingVertical: 8,
                  color: theme.colors.foreground,
                  backgroundColor: theme.colors.surface2,
                  fontSize: fonts.sm,
                }}
              />
            </View>
            {searchText.length > 0 ? (
              <ActionButton
                theme={theme}
                compact
                tone="muted"
                icon="X"
                label="清除"
                onPress={() => setSearchText("")}
              />
            ) : null}
          </View>

          <View style={{ flexDirection: "row", flexWrap: "wrap", gap: 6 }}>
            <FilterChip
              theme={theme}
              label="全部"
              active={filterMode === "all"}
              onPress={() => setFilterMode("all")}
            />
            <FilterChip
              theme={theme}
              label={`在线 (${stats.online})`}
              active={filterMode === "online"}
              onPress={() => setFilterMode("online")}
            />
            <FilterChip
              theme={theme}
              label={`含污点 (${stats.tainted})`}
              active={filterMode === "tainted"}
              onPress={() => setFilterMode("tainted")}
            />
            <FilterChip
              theme={theme}
              label={`隔离中 (${stats.quarantined})`}
              active={filterMode === "quarantined"}
              onPress={() => setFilterMode("quarantined")}
            />
            <FilterChip
              theme={theme}
              label="仅 Paseo"
              active={filterMode === "paseo"}
              onPress={() => setFilterMode("paseo")}
            />
          </View>
        </Card>

        {filteredAgents.length === 0 ? (
          <Card theme={theme}>
            <Text
              style={{
                color: data?.error
                  ? theme.colors.statusWarning
                  : theme.colors.foregroundMuted,
                fontSize: fonts.sm,
              }}
            >
              {data?.error
                ? "未能获取受控 Agent 资产列表（控制面接口返回错误，请查看上方提示并重试）。"
                : "没有匹配当前筛选条件的受控 Agent。"}
            </Text>
          </Card>
        ) : (
          <View style={{ gap: 8 }}>
            {filteredAgents.map((agent) => {
              const taintCount = getTaintCount(agent.taints);
              const matchedPaseoAgentId = resolvePaseoAgentId(agent);
              const matchedWorkspaceId = resolvePaseoWorkspaceId(agent);
              const agentKey = buildAgentListKey(agent);

              return (
                <Card
                  key={agentKey}
                  theme={theme}
                  borderColor={
                    agent.quarantined
                      ? theme.colors.statusDanger
                      : theme.colors.border
                  }
                >
                  <View
                    style={{
                      flexDirection: layout.compact ? "column" : "row",
                      alignItems: layout.compact ? "flex-start" : "center",
                      justifyContent: "space-between",
                      gap: 8,
                    }}
                  >
                    <View style={{ flex: 1, gap: 3 }}>
                      <Text
                        selectable
                        style={{
                          color: theme.colors.foreground,
                          fontFamily: MONOSPACE_FONT,
                          fontSize: fonts.base,
                          fontWeight: "700",
                        }}
                      >
                        {agent.agent_id}
                      </Text>
                      <Text
                        style={{
                          color: theme.colors.foregroundMuted,
                          fontSize: fonts.sm,
                        }}
                      >
                        分组: {agent.group_id} · 模式: {agent.mode} · 心跳:{" "}
                        {formatRelativeNs(agent.last_seen_ns)}
                        {agent.host ? ` · Host: ${agent.host}` : ""}
                      </Text>
                    </View>

                    <View style={{ flexDirection: "row", flexWrap: "wrap", gap: 6 }}>
                      <StatusBadge
                        theme={theme}
                        showDot
                        tone={getAgentStatusTone(agent)}
                        label={
                          agent.quarantined
                            ? "隔离中"
                            : agent.status === "online"
                              ? "在线"
                              : "离线"
                        }
                      />
                      <StatusBadge
                        theme={theme}
                        tone="accent"
                        label={`gen-${agent.policy_generation}`}
                      />
                      <StatusBadge
                        theme={theme}
                        tone={taintCount > 0 ? "warning" : "success"}
                        label={taintCount > 0 ? `污点 ${taintCount}` : "Clean"}
                      />
                      <StatusBadge
                        theme={theme}
                        tone={agent.deny_count > 0 ? "danger" : "muted"}
                        label={`Deny ${agent.deny_count}`}
                      />
                      <StatusBadge
                        theme={theme}
                        tone={agent.risk > 0 ? "warning" : "muted"}
                        label={`Risk ${agent.risk}`}
                      />
                    </View>
                  </View>

                  {taintCount > 0 ? (
                    <View style={{ flexDirection: "row", flexWrap: "wrap", gap: 4 }}>
                      {agent.taints.conf.map((label) => (
                        <StatusBadge
                          key={`${agent.agent_id}-c-${label}`}
                          theme={theme}
                          tone="danger"
                          label={`conf:${label}`}
                        />
                      ))}
                      {agent.taints.integ.map((label) => (
                        <StatusBadge
                          key={`${agent.agent_id}-i-${label}`}
                          theme={theme}
                          tone="warning"
                          label={`integ:${label}`}
                        />
                      ))}
                    </View>
                  ) : null}

                  <View style={{ flexDirection: "row", flexWrap: "wrap", gap: 8 }}>
                    {navigation?.openAgent && matchedPaseoAgentId ? (
                      <ActionButton
                        theme={theme}
                        compact
                        solid
                        tone="accent"
                        icon="Shield"
                        label="跳转到 Agent"
                        onPress={() =>
                          navigation.openAgent({ agentId: matchedPaseoAgentId })
                        }
                      />
                    ) : null}
                    {navigation?.openWorkspace && matchedWorkspaceId ? (
                      <ActionButton
                        theme={theme}
                        compact
                        tone="muted"
                        icon="Activity"
                        label="打开工作区"
                        onPress={() =>
                          navigation.openWorkspace({ workspaceId: matchedWorkspaceId })
                        }
                      />
                    ) : null}
                    <ActionButton
                      theme={theme}
                      compact
                      tone="muted"
                      icon="ExternalLink"
                      label="Web 控制台"
                      onPress={() => {
                        void handleOpenConsole({
                          workspaceId: matchedWorkspaceId,
                        });
                      }}
                    />
                  </View>
                </Card>
              );
            })}
          </View>
        )}
      </View>
    </ScrollView>
  );
}
