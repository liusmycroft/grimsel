import {
  type PluginSurfaceProps,
  useRpc,
  useSettings,
} from "@getpaseo/plugin/client";
import {
  Loading,
  ScrollView,
  SettingsAction,
  SettingsCard,
  SettingsInput,
  type SettingsInputHandle,
  SettingsRow,
  SettingsSection,
  SettingsSelect,
  SettingsSwitch,
  useToast,
} from "@getpaseo/plugin/client/ui";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useMemo, useRef, useState } from "react";
import { Text, View } from "react-native";
import {
  grimselGetConfigStatusRpc,
  grimselHealthRpc,
  grimselSetAdminTokenRpc,
} from "../shared/contracts";
import { isValidHttpUrl } from "../shared/identity";
import { isHealthStorageError, isHealthUnhealthy } from "../shared/pillState";
import {
  DEFAULT_DBOX_URL,
  DEFAULT_GRIMSEL_SETTINGS,
  DEFAULT_WEB_CONSOLE_URL,
  type GrimselPluginSettings,
  grimselSettings,
  grimselSettingsSchema,
} from "../shared/settings";
import {
  formatShortHash,
  getErrorMessage,
  grimselQueryKeys,
  parseStrictPositiveInt,
  resolveFontSizes,
} from "./themeHelpers";
import {
  ActionButton,
  AlertBanner,
  Card,
  MONOSPACE_FONT,
  StatusBadge,
} from "./uiPrimitives";

function parseProvidersList(raw: string): string[] {
  return raw
    .split(",")
    .map((part) => part.trim())
    .filter((part) => part.length > 0);
}

function formatSourceTag(source: string | undefined): string {
  switch (source) {
    case "pairing":
      return "自动配对 (pairing)";
    case "manifest":
      return "运行时清单 (manifest)";
    case "settings":
      return "手动设置 (settings)";
    case "env":
      return "环境变量 (env)";
    case "file":
      return "Daemon 文件 (file)";
    case "default":
      return "默认值 (default)";
    default:
      return "未配置";
  }
}

export function GrimselSettingsScreen({ theme, layout }: PluginSurfaceProps) {
  const fonts = resolveFontSizes(theme);
  const toast = useToast();
  const queryClient = useQueryClient();
  const settings = useSettings(grimselSettings);

  const getConfigStatus = useRpc(grimselGetConfigStatusRpc);
  const setAdminToken = useRpc(grimselSetAdminTokenRpc);
  const checkHealth = useRpc(grimselHealthRpc);

  const [draft, setDraft] = useState<GrimselPluginSettings>(DEFAULT_GRIMSEL_SETTINGS);
  const [ttlText, setTtlText] = useState(
    String(DEFAULT_GRIMSEL_SETTINGS.defaultTokenTtlSecs),
  );
  const [nonAmbientText, setNonAmbientText] = useState("");
  const [formKey, setFormKey] = useState(0);
  const [dirty, setDirty] = useState(false);
  const [showAdvanced, setShowAdvanced] = useState(false);

  const [adminTokenDraft, setAdminTokenDraft] = useState("");
  const adminTokenInputRef = useRef<SettingsInputHandle | null>(null);
  const [confirmResetDefaults, setConfirmResetDefaults] = useState(false);

  const readyValues = settings.status === "ready" ? settings.values : null;
  const readyRevision = settings.status === "ready" ? settings.revision : null;
  const lastSyncedRevisionRef = useRef<string | null>(null);

  useEffect(() => {
    if (!readyValues || !readyRevision) return;
    if (lastSyncedRevisionRef.current === readyRevision) return;
    lastSyncedRevisionRef.current = readyRevision;
    setDraft(readyValues);
    setTtlText(String(readyValues.defaultTokenTtlSecs));
    setNonAmbientText(readyValues.nonAmbientProviders.join(", "));
    setDirty(false);
    setFormKey((prev) => prev + 1);
  }, [readyRevision, readyValues]);

  const configStatusQuery = useQuery({
    queryKey: grimselQueryKeys.configStatus,
    queryFn: () => getConfigStatus({}),
    staleTime: 5_000,
    retry: 1,
  });

  const healthMutation = useMutation({
    mutationFn: () => {
      const candidateUrl = draft.dboxUrl.trim();
      return checkHealth({
        dboxUrlOverride:
          candidateUrl.length > 0 && isValidHttpUrl(candidateUrl)
            ? candidateUrl
            : undefined,
      });
    },
    onSuccess: (res) => {
      if (!res.reachable) {
        toast.error(res.error ?? "无法连接 Grimsel");
        return;
      }
      if (!res.authenticated) {
        toast.show("控制面可达，但 Admin Key 鉴权未通过或未配置", {
          variant: "warning",
        });
        return;
      }
      toast.show(`连接成功 (gen-${res.health?.generation ?? 0})`, {
        variant: "success",
      });
    },
    onError: (err) => {
      toast.error(getErrorMessage(err, "测试连接失败"));
    },
  });

  const saveTokenMutation = useMutation({
    mutationFn: (token: string) => setAdminToken({ token }),
    onSuccess: async (res, token) => {
      setAdminTokenDraft("");
      adminTokenInputRef.current?.replaceText("");
      await queryClient.invalidateQueries({ queryKey: grimselQueryKeys.all });
      if (token.trim().length === 0) {
        toast.show(
          res.source === "env"
            ? "已清除文件密钥（当前回退使用环境变量 Admin Key）"
            : res.source === "pairing"
              ? "已清除文件密钥（当前回退使用自动配对 Admin Key）"
              : "已清除已保存的 Admin Key",
          { variant: "info" },
        );
      } else {
        toast.show("Admin Key 已安全保存至 Paseo Daemon 侧", {
          variant: "success",
        });
      }
    },
    onError: (err) => {
      toast.error(getErrorMessage(err, "保存 Admin Key 失败"));
    },
  });

  const validation = useMemo(() => {
    const errors: Partial<Record<keyof GrimselPluginSettings, string>> = {};
    const dboxTrimmed = draft.dboxUrl.trim();
    if (dboxTrimmed.length > 0 && !isValidHttpUrl(dboxTrimmed)) {
      errors.dboxUrl = "留空以自动发现，或输入有效的 http:// / https:// 地址";
    }
    const webTrimmed = draft.webConsoleUrl.trim();
    if (webTrimmed.length > 0 && !isValidHttpUrl(webTrimmed)) {
      errors.webConsoleUrl = "留空以自动发现，或输入有效的 http:// / https:// 地址";
    }
    const stateRootTrimmed = draft.stateRoot.trim();
    if (stateRootTrimmed.length === 0) {
      errors.stateRoot = "状态目录不能为空";
    } else if (!stateRootTrimmed.startsWith("/")) {
      errors.stateRoot = "状态目录必须为宿主机绝对路径（以 / 开头）";
    }
    if (draft.fixedGroupId.trim().length === 0) {
      errors.fixedGroupId = "默认/固定分组 ID 不能为空";
    }
    const parsedTtl = parseStrictPositiveInt(ttlText);
    if (parsedTtl === null || parsedTtl < 60 || parsedTtl > 604800) {
      errors.defaultTokenTtlSecs = "TTL 必须为 60 到 604800 之间的纯整数（秒）";
    }
    const wrapperTrimmed = draft.wrapperPath.trim();
    if (wrapperTrimmed.length > 0 && !wrapperTrimmed.startsWith("/")) {
      errors.wrapperPath = "留空以自动发现，或输入宿主机绝对路径（以 / 开头）";
    }
    return {
      errors,
      parsedTtl,
      hasErrors: Object.keys(errors).length > 0,
    };
  }, [draft, ttlText]);

  const updateDraft = <K extends keyof GrimselPluginSettings>(
    key: K,
    value: GrimselPluginSettings[K],
  ) => {
    setDraft((prev) => ({ ...prev, [key]: value }));
    setDirty(true);
  };

  const handleSaveSettings = async (overridePatch?: Partial<GrimselPluginSettings>) => {
    if (settings.status !== "ready") return;
    if (!overridePatch && (validation.hasErrors || validation.parsedTtl === null)) {
      toast.error("请先修正表单中的校验错误");
      return;
    }
    const base = overridePatch ? { ...settings.values, ...overridePatch } : draft;
    const candidate: GrimselPluginSettings = {
      ...base,
      dboxUrl: base.dboxUrl.trim(),
      webConsoleUrl: base.webConsoleUrl.trim(),
      wrapperPath: base.wrapperPath.trim(),
      stateRoot: base.stateRoot.trim(),
      fixedGroupId: base.fixedGroupId.trim(),
      defaultTokenTtlSecs: overridePatch
        ? base.defaultTokenTtlSecs
        : (validation.parsedTtl ?? base.defaultTokenTtlSecs),
      nonAmbientProviders: overridePatch
        ? base.nonAmbientProviders
        : parseProvidersList(nonAmbientText),
      // Keep deprecated v1 wrapAgents aligned with explicit legacy opt-in flag.
      wrapAgents: base.wrapAllLegacyProviders,
    };
    const parsed = grimselSettingsSchema.safeParse(candidate);
    if (!parsed.success) {
      toast.error(parsed.error.issues[0]?.message ?? "配置校验失败");
      return;
    }
    const ok = await settings.save(parsed.data, settings.revision);
    if (ok) {
      if (!overridePatch) {
        setDirty(false);
      }
      await queryClient.invalidateQueries({ queryKey: grimselQueryKeys.all });
      toast.show(
        overridePatch ? "已确认迁移提示" : "Grimsel 插件设置已保存",
        { variant: "success" },
      );
    } else {
      toast.error(settings.saveError ?? "保存设置失败");
    }
  };

  const handleDiscardEdits = () => {
    if (settings.status !== "ready") return;
    setDraft(settings.values);
    setTtlText(String(settings.values.defaultTokenTtlSecs));
    setNonAmbientText(settings.values.nonAmbientProviders.join(", "));
    setDirty(false);
    setFormKey((prev) => prev + 1);
  };

  const handleResetDefaults = async () => {
    const ok = await settings.reset();
    setConfirmResetDefaults(false);
    if (ok) {
      await queryClient.invalidateQueries({ queryKey: grimselQueryKeys.all });
      toast.show("已恢复默认设置", { variant: "info" });
    } else {
      toast.error(settings.saveError ?? "恢复默认设置失败");
    }
  };

  if (settings.status === "loading") {
    return (
      <View style={{ flex: 1, backgroundColor: theme.colors.surface0 }}>
        <Loading />
      </View>
    );
  }

  if (settings.status === "error") {
    return (
      <View
        style={{
          flex: 1,
          padding: layout.compact ? 16 : 24,
          backgroundColor: theme.colors.surface0,
        }}
      >
        <AlertBanner
          theme={theme}
          tone="danger"
          title="加载插件设置失败"
          message={settings.error}
          trailing={
            <ActionButton
              theme={theme}
              compact
              tone="danger"
              icon="RefreshCw"
              label="重试"
              onPress={() => {
                void settings.reload();
              }}
            />
          }
        />
      </View>
    );
  }

  if (settings.status === "invalid") {
    return (
      <View
        style={{
          flex: 1,
          padding: layout.compact ? 16 : 24,
          backgroundColor: theme.colors.surface0,
        }}
      >
        <AlertBanner
          theme={theme}
          tone="warning"
          title="当前已保存的插件设置格式无效"
          message={settings.error}
          trailing={
            <ActionButton
              theme={theme}
              compact
              tone="warning"
              label="恢复默认设置"
              onPress={() => {
                void handleResetDefaults();
              }}
            />
          }
        />
      </View>
    );
  }

  const configStatus = configStatusQuery.data;
  const healthResult = healthMutation.data;
  const pad = layout.compact ? 14 : 20;

  const adminTokenStatusTone = configStatus?.adminTokenConfigured
    ? "success"
    : "warning";
  const adminTokenStatusLabel = configStatus?.adminTokenConfigured
    ? `已配置 (${configStatus.adminTokenSource})`
    : "未配置";

  const wrapperReady =
    Boolean(configStatus?.wrapperExists) && Boolean(configStatus?.wrapperExecutable);
  const boxReady = Boolean(configStatus?.boxBinExecutable);
  const runtimeTone = !configStatus
    ? "muted"
    : wrapperReady && boxReady
      ? "success"
      : configStatus.wrapperExists || configStatus.boxBinPath
        ? "warning"
        : "danger";
  const runtimeLabel = !configStatus
    ? "检查中..."
    : wrapperReady && boxReady
      ? `就绪 (${configStatus.wrapperSource})`
      : !configStatus.wrapperPath
        ? "未发现 Launcher"
        : !wrapperReady
          ? "Launcher 不可执行"
          : "缺少 Grimsel Box 运行时 (strands-box)";

  const managedProviders = configStatus?.managedProviders ?? [];
  const legacyWrapEffective = draft.wrapAllLegacyProviders || draft.wrapAgents;

  return (
    <ScrollView
      style={{ flex: 1, backgroundColor: theme.colors.surface0 }}
      contentContainerStyle={{ padding: pad, gap: 16 }}
    >
      {settings.saveError ? (
        <AlertBanner
          theme={theme}
          tone="danger"
          title="保存设置失败"
          message={settings.saveError}
        />
      ) : null}

      {readyValues?.legacyWrapMigrationPending ? (
        <AlertBanner
          theme={theme}
          tone="warning"
          icon="Shield"
          title="已升级至独立 Grimsel Providers（默认不再拦截普通 Provider）"
          message="普通 Claude / Codex / OpenCode / Pi 会话现保持原生运行。需要沙箱与 Grimsel 策略保护时，请在新建 Agent 时直接选择「Claude Code · Grimsel」、「Codex · Grimsel」或「OpenCode · Grimsel」。如需兼容旧版全局包裹，可在下方高级诊断中手动开启。"
          trailing={
            <ActionButton
              theme={theme}
              compact
              tone="warning"
              label="我知道了"
              disabled={settings.saving}
              onPress={() => {
                void handleSaveSettings({ legacyWrapMigrationPending: false });
              }}
            />
          }
        />
      ) : null}

      {dirty ? (
        <AlertBanner
          theme={theme}
          tone="warning"
          icon="Settings"
          title="有未保存的设置更改"
          message="点击保存将配置持久化到当前 Paseo Daemon。"
          trailing={
            <View style={{ flexDirection: "row", gap: 6 }}>
              <ActionButton
                theme={theme}
                compact
                tone="muted"
                label="放弃"
                disabled={settings.saving}
                onPress={handleDiscardEdits}
              />
              <ActionButton
                theme={theme}
                compact
                solid
                tone="accent"
                label={settings.saving ? "保存中..." : "保存"}
                disabled={settings.saving || validation.hasErrors}
                onPress={() => {
                  void handleSaveSettings();
                }}
              />
            </View>
          }
        />
      ) : null}

      <SettingsSection title="连接与自动配对状态">
        <SettingsCard>
          <SettingsRow
            label="自动配对状态 (grimsel paseo)"
            hint={
              configStatus?.pairingError
                ? `配对文件解析失败: ${configStatus.pairingError}`
                : configStatus?.pairingLoaded
                  ? `已自动加载: ${configStatus.pairingFilePath}`
                  : "未检测到配对文件；在宿主机运行 `grimsel paseo` 即可零配置自动配对"
            }
          >
            <StatusBadge
              theme={theme}
              showDot
              tone={
                configStatus?.pairingError
                  ? "danger"
                  : configStatus?.pairingLoaded
                    ? "success"
                    : "muted"
              }
              label={
                configStatus?.pairingError
                  ? "配对异常"
                  : configStatus?.pairingLoaded
                    ? "已自动配对"
                    : "未配对"
              }
            />
          </SettingsRow>

          <SettingsRow
            label="控制面地址 (dboxUrl)"
            hint={
              configStatus
                ? `${configStatus.dboxUrl} · 来源: ${formatSourceTag(configStatus.dboxUrlSource)}`
                : "正在解析生效地址..."
            }
          >
            <StatusBadge
              theme={theme}
              tone="accent"
              label={configStatus?.dboxUrlSource ?? "..."}
            />
          </SettingsRow>

          <SettingsRow
            label="Admin Key 凭据（仅保存在 Daemon 侧）"
            hint={
              configStatus
                ? `当前由插件跟踪的活跃短期 Agent Key 数: ${configStatus.activeTokenCount}`
                : "正在查询 Daemon 凭据状态..."
            }
          >
            <StatusBadge
              theme={theme}
              showDot
              tone={adminTokenStatusTone}
              label={adminTokenStatusLabel}
            />
          </SettingsRow>

          <SettingsRow
            label="Grimsel Box 运行时与启动器"
            hint={
              configStatus?.wrapperPath
                ? `${configStatus.wrapperPath}${configStatus.boxBinPath ? ` · Box: ${configStatus.boxBinPath}` : ""}`
                : "自动从配对文件或 ~/.grimsel/runtimes/current/runtime-manifest.json 发现"
            }
          >
            <StatusBadge
              theme={theme}
              showDot
              tone={runtimeTone}
              label={runtimeLabel}
            />
          </SettingsRow>

          <SettingsAction
            label="测试连接 (GET /v1/health)"
            hint="验证当前控制面可达性、Admin Key 鉴权有效性及线上策略版本。"
            actionLabel={healthMutation.isPending ? "测试中..." : "测试连接"}
            disabled={healthMutation.isPending || Boolean(validation.errors.dboxUrl)}
            onPress={() => healthMutation.mutate()}
          />
        </SettingsCard>

        {healthResult ? (
          <Card
            theme={theme}
            borderColor={
              !healthResult.reachable || isHealthUnhealthy(healthResult.health)
                ? theme.colors.statusDanger
                : healthResult.authenticated
                  ? theme.colors.statusSuccess
                  : theme.colors.statusWarning
            }
          >
            <View
              style={{
                flexDirection: "row",
                flexWrap: "wrap",
                alignItems: "center",
                gap: 6,
              }}
            >
              <StatusBadge
                theme={theme}
                showDot
                tone={
                  !healthResult.reachable || isHealthUnhealthy(healthResult.health)
                    ? "danger"
                    : "success"
                }
                label={
                  !healthResult.reachable
                    ? "控制面不可达"
                    : healthResult.health?.poisoned
                      ? "控制面 POISONED"
                      : isHealthStorageError(healthResult.health)
                        ? "存储异常 (storage_error)"
                        : isHealthUnhealthy(healthResult.health)
                          ? `状态异常 (${healthResult.health?.status})`
                          : "控制面运行正常"
                }
              />
              <StatusBadge
                theme={theme}
                tone={healthResult.authenticated ? "success" : "warning"}
                label={healthResult.authenticated ? "Admin 鉴权通过" : "鉴权未通过 / 未配置"}
              />
              {healthResult.health ? (
                <StatusBadge
                  theme={theme}
                  tone="accent"
                  label={`gen-${healthResult.health.generation}`}
                />
              ) : null}
            </View>

            <Text
              style={{
                color: theme.colors.foregroundMuted,
                fontFamily: MONOSPACE_FONT,
                fontSize: fonts.code,
              }}
            >
              目标: {healthResult.dboxUrl}
            </Text>

            {healthResult.health ? (
              <Text style={{ color: theme.colors.foreground, fontSize: fonts.sm }}>
                状态: {healthResult.health.status} · Policy Hash:{" "}
                {formatShortHash(healthResult.health.policy_hash, 14)}
                {healthResult.health.model_hash
                  ? ` · Model Hash: ${formatShortHash(healthResult.health.model_hash, 14)}`
                  : ""}{" "}
                · 留存事件: {healthResult.health.retained_events}
              </Text>
            ) : null}

            {healthResult.error ? (
              <Text style={{ color: theme.colors.statusDanger, fontSize: fonts.sm }}>
                详情: {healthResult.error}
              </Text>
            ) : null}
          </Card>
        ) : null}
      </SettingsSection>

      <SettingsSection title="Grimsel 受控 Providers">
        <SettingsCard>
          {managedProviders.length === 0 ? (
            <SettingsRow
              label="正在检测受控 Provider 状态..."
              hint="Claude Code · Grimsel / Codex · Grimsel / OpenCode · Grimsel"
            >
              <StatusBadge theme={theme} tone="muted" label="检测中" />
            </SettingsRow>
          ) : (
            managedProviders.map((provider) => (
              <SettingsRow
                key={provider.id}
                label={provider.label}
                hint={
                  provider.diagnostic
                    ? `${provider.command.join(" ")} — ${provider.diagnostic}`
                    : `命令: ${provider.command.join(" ")} · 强制 Grimsel Box fail-closed 沙箱执行`
                }
              >
                <StatusBadge
                  theme={theme}
                  showDot
                  tone={provider.available ? "success" : "warning"}
                  label={provider.available ? "就绪" : "不可用"}
                />
              </SettingsRow>
            ))
          )}
          <SettingsAction
            label="刷新 Provider 与运行时状态"
            hint="普通 Paseo Providers（claude / codex / opencode / pi）默认不受影响，零开销透传。"
            actionLabel={configStatusQuery.isFetching ? "刷新中..." : "刷新状态"}
            disabled={configStatusQuery.isFetching}
            onPress={() => {
              void configStatusQuery.refetch();
            }}
          />
        </SettingsCard>
      </SettingsSection>

      <SettingsSection title="策略分组与拦截告警">
        <SettingsCard>
          <SettingsSwitch
            label="拦截时推送原生通知 (notifyOnDeny)"
            hint="监听 /v1/audit/stream?decision=deny 并在受控 Agent 被拦截时推送通知"
            value={draft.notifyOnDeny}
            onValueChange={(val) => updateDraft("notifyOnDeny", val)}
          />
          <SettingsSelect
            label="策略分组模式 (groupMode)"
            hint="per-workspace 使同一工作区内受控 Agent 共享风险/IFC 状态且跨工作区隔离"
            value={draft.groupMode}
            options={[
              { value: "per-workspace", label: "按工作区分组 (per-workspace)" },
              { value: "fixed", label: "固定分组 (fixed)" },
            ]}
            onValueChange={(value) => updateDraft("groupMode", value)}
          />
          <SettingsInput
            key={`fixedGroupId-${formKey}`}
            label="固定 / 回退分组 ID (fixedGroupId)"
            hint="fixed 模式始终使用该分组；per-workspace 模式在无工作区时回退使用该分组"
            error={validation.errors.fixedGroupId}
            initialValue={draft.fixedGroupId}
            placeholder="paseo"
            onChangeText={(text) => updateDraft("fixedGroupId", text)}
          />
        </SettingsCard>
      </SettingsSection>

      <SettingsSection title="高级诊断与手动覆盖">
        <SettingsCard>
          <SettingsAction
            label={showAdvanced ? "收起高级设置与诊断" : "展开高级设置与诊断"}
            hint="通常由 `grimsel paseo` 自动配对，无需手动填写路径或地址。"
            actionLabel={showAdvanced ? "收起" : "展开"}
            onPress={() => setShowAdvanced((v) => !v)}
          />

          {showAdvanced ? (
            <>
              <SettingsInput
                key={`dboxUrl-${formKey}`}
                label="覆盖控制面地址 (dboxUrl，留空自动发现)"
                hint={`当前生效: ${configStatus?.dboxUrl ?? DEFAULT_DBOX_URL}`}
                error={validation.errors.dboxUrl}
                initialValue={draft.dboxUrl}
                placeholder={`自动发现 (${configStatus?.dboxUrl ?? DEFAULT_DBOX_URL})`}
                onChangeText={(text) => updateDraft("dboxUrl", text)}
              />
              <SettingsInput
                key={`webConsoleUrl-${formKey}`}
                label="覆盖 Web 控制台地址 (webConsoleUrl，留空自动发现)"
                hint={`当前生效: ${configStatus?.webConsoleUrl ?? DEFAULT_WEB_CONSOLE_URL}`}
                error={validation.errors.webConsoleUrl}
                initialValue={draft.webConsoleUrl}
                placeholder={`自动发现 (${configStatus?.webConsoleUrl ?? DEFAULT_WEB_CONSOLE_URL})`}
                onChangeText={(text) => updateDraft("webConsoleUrl", text)}
              />
              <SettingsInput
                ref={adminTokenInputRef}
                label="手动覆盖 Daemon Admin Key（只写不回显）"
                hint="优先级高于环境变量与自动配对文件；仅保存在 Paseo Daemon 主机。"
                initialValue=""
                secureTextEntry
                placeholder="输入新的 dbox-server Admin Key"
                onChangeText={setAdminTokenDraft}
              />
              <SettingsAction
                label="写入手动 Admin Key"
                hint="写入 Daemon 侧 0600 凭据文件并清空输入框。"
                actionLabel={saveTokenMutation.isPending ? "写入中..." : "保存密钥"}
                disabled={
                  saveTokenMutation.isPending || adminTokenDraft.trim().length === 0
                }
                onPress={() => saveTokenMutation.mutate(adminTokenDraft.trim())}
              />
              {configStatus?.adminTokenSource === "file" ? (
                <SettingsAction
                  label="清除手动保存的 Admin Key"
                  hint="清除后将回退到环境变量或自动配对文件。"
                  actionLabel="清除密钥"
                  disabled={saveTokenMutation.isPending}
                  onPress={() => saveTokenMutation.mutate("")}
                />
              ) : null}
              <SettingsInput
                key={`wrapperPath-${formKey}`}
                label="覆盖 Launch Wrap 脚本路径 (wrapperPath，留空自动发现)"
                hint={
                  configStatus?.wrapperPath
                    ? `当前自动解析: ${configStatus.wrapperPath}`
                    : "自动从配对文件或 ~/.grimsel/runtimes/current/runtime-manifest.json 解析"
                }
                error={validation.errors.wrapperPath}
                initialValue={draft.wrapperPath}
                placeholder="留空自动发现 run-paseo-in-grimsel-box.sh"
                onChangeText={(text) => updateDraft("wrapperPath", text)}
              />
              <SettingsInput
                key={`stateRoot-${formKey}`}
                label="沙箱状态根目录 (stateRoot)"
                hint="每个受控 Agent 的 GRIMSEL_BOX_DIR 创建于 <stateRoot>/<sanitized_agent_id> (0700)"
                error={validation.errors.stateRoot}
                initialValue={draft.stateRoot}
                placeholder="/tmp/grimsel-box-paseo-state"
                onChangeText={(text) => updateDraft("stateRoot", text)}
              />
              <SettingsInput
                key={`defaultTokenTtlSecs-${formKey}`}
                label="Agent Key 默认有效期（秒）"
                hint="每个受控会话向 Grimsel (/v1/keys) 领取的独立短期 Agent Key TTL（60–604800，默认 86400）"
                error={validation.errors.defaultTokenTtlSecs}
                initialValue={ttlText}
                placeholder="86400"
                onChangeText={(text) => {
                  setTtlText(text);
                  setDirty(true);
                }}
              />
              <SettingsInput
                key={`nonAmbientProviders-${formKey}`}
                label="强制委托授权 (require_delegation) 的 Provider 列表"
                hint="逗号分隔的 provider ID（如 grimsel-codex, grimsel-opencode），命中时以 require_delegation=true 签发 Agent Key"
                initialValue={nonAmbientText}
                placeholder="留空表示默认不强制委托单 (require_delegation=false)"
                onChangeText={(text) => {
                  setNonAmbientText(text);
                  setDirty(true);
                }}
              />
              <SettingsSwitch
                label="兼容模式：全局包裹普通 Paseo Providers（默认关闭）"
                hint="仅用于旧版迁移。开启后会将普通 claude/codex/opencode/pi 也送入 grimsel-box 沙箱。"
                value={legacyWrapEffective}
                onValueChange={(val) => {
                  setDraft((prev) => ({
                    ...prev,
                    wrapAllLegacyProviders: val,
                    wrapAgents: val,
                  }));
                  setDirty(true);
                }}
              />
              <SettingsSwitch
                label="包裹工作区终端 (wrapTerminals，默认关闭)"
                hint="通过 terminal.create.before 为工作区交互式终端套用沙箱包装"
                value={draft.wrapTerminals}
                onValueChange={(val) => updateDraft("wrapTerminals", val)}
              />
              <SettingsSwitch
                label="包裹工作区命令 (wrapCommands，默认关闭)"
                hint="通过 command.run.before 包裹工作区脚本与钩子命令"
                value={draft.wrapCommands}
                onValueChange={(val) => updateDraft("wrapCommands", val)}
              />
              <SettingsRow
                label="运行时清单 (runtime-manifest.json)"
                hint={configStatus?.runtimeManifestPath ?? "未检测到 runtime-manifest.json"}
              >
                <StatusBadge
                  theme={theme}
                  tone={configStatus?.runtimeManifestPath ? "success" : "muted"}
                  label={configStatus?.runtimeManifestPath ? "已定位" : "无"}
                />
              </SettingsRow>
            </>
          ) : null}
        </SettingsCard>
      </SettingsSection>

      <SettingsSection title="保存与重置">
        <SettingsCard>
          <SettingsAction
            label="保存配置更改"
            hint={dirty ? "当前存在尚未保存的改动" : "所有设置已与 Daemon 同步"}
            actionLabel={settings.saving ? "保存中..." : "保存设置"}
            disabled={!dirty || settings.saving || validation.hasErrors}
            onPress={() => {
              void handleSaveSettings();
            }}
          />
          {dirty ? (
            <SettingsAction
              label="放弃未保存的改动"
              hint="恢复到当前已保存的配置快照"
              actionLabel="放弃改动"
              disabled={settings.saving}
              onPress={handleDiscardEdits}
            />
          ) : null}
          {!confirmResetDefaults ? (
            <SettingsAction
              label="恢复默认设置"
              hint="重置插件设置项为默认值（不影响 Daemon 侧 Admin Key 或自动配对文件）"
              actionLabel="恢复默认"
              disabled={settings.saving}
              onPress={() => setConfirmResetDefaults(true)}
            />
          ) : (
            <SettingsRow
              label="确认恢复所有设置项为默认值？"
              hint="此操作不会删除 Admin Token 或自动配对文件。"
            >
              <View style={{ flexDirection: "row", gap: 8 }}>
                <ActionButton
                  theme={theme}
                  compact
                  solid
                  tone="danger"
                  label="确认恢复"
                  disabled={settings.saving}
                  onPress={() => {
                    void handleResetDefaults();
                  }}
                />
                <ActionButton
                  theme={theme}
                  compact
                  tone="muted"
                  label="取消"
                  disabled={settings.saving}
                  onPress={() => setConfirmResetDefaults(false)}
                />
              </View>
            </SettingsRow>
          )}
        </SettingsCard>
      </SettingsSection>
    </ScrollView>
  );
}
