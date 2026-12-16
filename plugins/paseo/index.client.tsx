import type { PluginCleanup } from "@getpaseo/plugin";
import type { PluginClientContext } from "@getpaseo/plugin/client";
import { GrimselComposerPill } from "./client/ComposerPill";
import {
  GrimselOverviewScreen,
  GrimselSidebarItem,
} from "./client/OverviewScreen";
import {
  GrimselAgentRuntimePanel,
  GrimselWorkspaceRuntimePanel,
} from "./client/RuntimePanel";
import { GrimselSettingsScreen } from "./client/SettingsScreen";

export default function contribute(client: PluginClientContext) {
  const removers: PluginCleanup[] = [];

  removers.push(
    client.addScreen({
      id: "overview",
      title: "Grimsel",
      Component: GrimselOverviewScreen,
    }),
  );

  removers.push(
    client.addSidebarHeaderItem({
      id: "overview",
      title: "Grimsel",
      Component: GrimselSidebarItem,
    }),
  );

  removers.push(
    client.addAgentPanel({
      id: "grimsel-runtime",
      title: "Grimsel 风控",
      icon: "Shield",
      locations: ["workspace", "explorer"],
      minWidth: 360,
      Component: GrimselAgentRuntimePanel,
    }),
  );

  removers.push(
    client.addWorkspacePanel({
      id: "grimsel-workspace-runtime",
      title: "工作区风控",
      icon: "ShieldCheck",
      locations: ["workspace", "explorer"],
      minWidth: 360,
      Component: GrimselWorkspaceRuntimePanel,
    }),
  );

  removers.push(
    client.addComposerPillItem({
      id: "grimsel-status",
      title: "Grimsel",
      Component: GrimselComposerPill,
    }),
  );

  removers.push(
    client.addSettingsScreen({
      id: "grimsel-settings",
      title: "Grimsel",
      icon: "Shield",
      Component: GrimselSettingsScreen,
    }),
  );

  removers.push(
    client.addCommandCenterItem({
      id: "open-grimsel-overview",
      title: "打开 Grimsel 安全总览",
      icon: "Shield",
      keywords: ["grimsel", "security", "audit", "sandbox"],
      context: "global",
      onSelect({ openScreen }) {
        openScreen({ screenId: "overview" });
      },
    }),
  );

  removers.push(
    client.addCommandCenterItem({
      id: "open-grimsel-settings",
      title: "打开 Grimsel 插件设置",
      icon: "Settings",
      keywords: ["grimsel", "settings", "token", "wrapper"],
      context: "global",
      onSelect({ openSettings }) {
        openSettings("grimsel-settings");
      },
    }),
  );

  removers.push(
    client.addCommandCenterItem({
      id: "open-agent-grimsel-runtime",
      title: "打开当前 Agent 的 Grimsel 风控面板",
      icon: "ShieldAlert",
      keywords: ["grimsel", "runtime", "taint", "quarantine", "audit"],
      context: "agent",
      onSelect({ agent, workspaceLayout }) {
        workspaceLayout.open(
          { panelId: "grimsel-runtime", params: { agentId: agent.id } },
          { placement: { type: "explorer" }, intent: "reveal" },
        );
      },
    }),
  );

  removers.push(
    client.addCommandCenterItem({
      id: "open-workspace-grimsel-runtime",
      title: "打开当前工作区的 Grimsel 风控面板",
      icon: "ShieldCheck",
      keywords: ["grimsel", "workspace", "audit", "policy"],
      context: "workspace",
      onSelect({ workspaceLayout }) {
        workspaceLayout.open(
          { panelId: "grimsel-workspace-runtime" },
          { placement: { type: "explorer" }, intent: "reveal" },
        );
      },
    }),
  );

  if (typeof client.onNotificationOpen === "function") {
    removers.push(
      client.onNotificationOpen(({ event, navigation, openScreen }) => {
        const rawAgentId = event.data?.paseoAgentId ?? event.data?.agentId;
        if (typeof rawAgentId === "string" && rawAgentId.trim().length > 0) {
          navigation.openAgent({ agentId: rawAgentId });
          return;
        }
        const rawWorkspaceId = event.data?.workspaceId;
        if (typeof rawWorkspaceId === "string" && rawWorkspaceId.trim().length > 0) {
          navigation.openWorkspace({ workspaceId: rawWorkspaceId });
          return;
        }
        openScreen({ screenId: "overview" });
      }),
    );
  }

  return async () => {
    for (let i = removers.length - 1; i >= 0; i -= 1) {
      await removers[i]();
    }
  };
}
