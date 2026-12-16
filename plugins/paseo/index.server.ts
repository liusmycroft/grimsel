import type { PluginServerContext } from "@getpaseo/plugin/server";
import { createAuditWatcher } from "./server/auditWatcher";
import { registerHooks } from "./server/hooks";
import { createLaunchStateTracker } from "./server/launchState";
import { registerManagedProviders } from "./server/providers";
import { registerRpcHandlers } from "./server/rpc";
import { createSecretStore } from "./server/secretStore";
import { registerGrimselSettings } from "./server/settings";
import { createTokenMaintenance, createTokenStore } from "./server/tokenStore";

export default function contribute(server: PluginServerContext) {
  const settingsService = registerGrimselSettings(server);
  const secretStore = createSecretStore();
  const tokenStore = createTokenStore();
  const launchStateTracker = createLaunchStateTracker();

  // Register three independent fail-closed Grimsel managed ACP providers:
  // grimsel-claude, grimsel-codex, and grimsel-opencode.
  registerManagedProviders(server, {
    settingsService,
    secretStore,
    launchStateTracker,
  });

  // Background maintenance handles startup reconcile retries with backoff,
  // pendingRevoke retries, expired terminal/command sweeps, and preemptive renewal.
  const tokenMaintenance = createTokenMaintenance({
    settingsService,
    secretStore,
    tokenStore,
  });
  tokenMaintenance.start();

  const disposeHooks = registerHooks(server, {
    settingsService,
    secretStore,
    tokenStore,
    launchStateTracker,
  });

  const disposeRpc = registerRpcHandlers(server, {
    settingsService,
    secretStore,
    tokenStore,
    launchStateTracker,
  });

  const auditWatcher = createAuditWatcher({
    notifications: server.notifications,
    settingsService,
    secretStore,
    tokenStore,
  });
  auditWatcher.start();

  return async () => {
    await Promise.all([auditWatcher.stop(), tokenMaintenance.stop()]);
    disposeRpc();
    disposeHooks();
    tokenStore.clearEphemeralSecrets();
  };
}
