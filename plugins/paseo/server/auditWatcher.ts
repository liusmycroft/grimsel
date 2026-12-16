import type {
  PluginNotificationOpenTarget,
  PluginNotifications,
  PluginNotificationSendResult,
} from "@getpaseo/plugin/server";
import type { DecisionAuditRecord } from "../shared/contracts";
import { MANAGED_GRIMSEL_PROVIDERS, normalizeBaseUrl } from "../shared/identity";
import { redactSecrets, type SecretStore } from "./secretStore";
import type { SettingsService } from "./settings";
import type { TokenStore } from "./tokenStore";
import { createGrimselClient, type GrimselClient, type GrimselClientOptions } from "./grimselClient";

export interface AuditWatcherStats {
  sent: number;
  suppressed: number;
  deduplicated: number;
  rateLimited: number;
  sendErrors: number;
  lastEventId: number | null;
  reconnectCount: number;
}

export interface AuditWatcherOptions {
  notifications: PluginNotifications;
  settingsService: SettingsService;
  secretStore: SecretStore;
  tokenStore: TokenStore;
  createClient?: (options: GrimselClientOptions) => GrimselClient;
  initialBackoffMs?: number;
  maxBackoffMs?: number;
  logger?: {
    info?: (message: string) => void;
    warn?: (message: string) => void;
  };
}

export interface AuditWatcher {
  start(): void;
  restart(): void;
  stop(): Promise<void>;
  getStats(): AuditWatcherStats;
}

const DEFAULT_INITIAL_BACKOFF_MS = 1_000;
const DEFAULT_MAX_BACKOFF_MS = 30_000;
const MAX_LAGGED_RESYNC_PAGES = 10;
const LAGGED_RESYNC_PAGE_LIMIT = 100;
const MAX_SEEN_AUDIT_IDS = 4096;

function extractFallbackPaseoAgentId(grimselAgentId: string): string | null {
  if (!grimselAgentId.startsWith("paseo-")) {
    return null;
  }
  const rest = grimselAgentId.slice("paseo-".length);
  for (const managedProvider of MANAGED_GRIMSEL_PROVIDERS) {
    const prefix = `${managedProvider}-`;
    if (rest.startsWith(prefix)) {
      const candidate = rest.slice(prefix.length).trim();
      return candidate.length > 0 ? candidate : null;
    }
  }
  const sep = rest.indexOf("-");
  if (sep <= 0 || sep >= rest.length - 1) {
    return null;
  }
  const candidate = rest.slice(sep + 1).trim();
  return candidate.length > 0 ? candidate : null;
}

function truncateText(text: string, maxLen: number): string {
  if (text.length <= maxLen) {
    return text;
  }
  return `${text.slice(0, Math.max(0, maxLen - 3))}...`;
}

function buildDenyNotificationBody(record: DecisionAuditRecord): string {
  const policies =
    record.determining_policies.length > 0
      ? record.determining_policies.slice(0, 3).join(", ")
      : "default-deny";
  const reason = record.errors.length > 0 ? ` — ${record.errors[0]}` : "";
  return truncateText(
    `Agent ${record.agent_id} denied (${policies})${reason}`,
    220,
  );
}

function waitWithCancel(ms: number, signal: AbortSignal): Promise<boolean> {
  if (signal.aborted) {
    return Promise.resolve(false);
  }
  return new Promise<boolean>((resolve) => {
    const onAbort = (): void => {
      clearTimeout(timer);
      resolve(false);
    };
    const timer = setTimeout(() => {
      signal.removeEventListener("abort", onAbort);
      resolve(true);
    }, ms);
    signal.addEventListener("abort", onAbort, { once: true });
  });
}

function waitUntilSignal(signal: AbortSignal): Promise<void> {
  if (signal.aborted) {
    return Promise.resolve();
  }
  return new Promise<void>((resolve) => {
    signal.addEventListener("abort", () => resolve(), { once: true });
  });
}

export function createAuditWatcher(options: AuditWatcherOptions): AuditWatcher {
  const createClient = options.createClient ?? createGrimselClient;
  const initialBackoffMs = options.initialBackoffMs ?? DEFAULT_INITIAL_BACKOFF_MS;
  const maxBackoffMs = options.maxBackoffMs ?? DEFAULT_MAX_BACKOFF_MS;
  const logWarn = options.logger?.warn ?? ((msg: string) => console.warn(msg));

  let started = false;
  let stopped = false;
  let loopPromise: Promise<void> | null = null;
  let cycleController: AbortController | null = null;
  let unsubSettings: (() => void) | null = null;
  let unsubSecret: (() => void) | null = null;

  let lastEventId: number | null = null;
  let lastConnectedUrl: string | null = null;
  const seenAuditIds = new Set<number>();

  const markAuditIdSeen = (auditId: number): void => {
    if (seenAuditIds.has(auditId)) {
      return;
    }
    seenAuditIds.add(auditId);
    if (seenAuditIds.size > MAX_SEEN_AUDIT_IDS) {
      const dropCount = Math.floor(MAX_SEEN_AUDIT_IDS / 2);
      let dropped = 0;
      for (const id of seenAuditIds) {
        seenAuditIds.delete(id);
        dropped += 1;
        if (dropped >= dropCount) {
          break;
        }
      }
    }
  };

  const stats: AuditWatcherStats = {
    sent: 0,
    suppressed: 0,
    deduplicated: 0,
    rateLimited: 0,
    sendErrors: 0,
    lastEventId: null,
    reconnectCount: 0,
  };

  const resolveNotificationTarget = (
    record: DecisionAuditRecord,
  ): {
    managed: boolean;
    open?: PluginNotificationOpenTarget;
    paseoAgentId?: string;
    workspaceId?: string;
  } => {
    const tracked = options.tokenStore.findByGrimselAgentId(record.agent_id);
    if (tracked) {
      const workspaceId = tracked.workspaceId ?? undefined;
      if (tracked.paseoAgentId) {
        return {
          managed: true,
          open: { type: "agent", agentId: tracked.paseoAgentId },
          paseoAgentId: tracked.paseoAgentId,
          workspaceId,
        };
      }
      if (workspaceId) {
        return {
          managed: true,
          open: { type: "workspace", workspaceId },
          workspaceId,
        };
      }
      return {
        managed: true,
        open: { type: "screen", screenId: "overview" },
      };
    }

    if (record.agent_id.startsWith("paseo-")) {
      const fallbackAgentId = extractFallbackPaseoAgentId(record.agent_id);
      if (fallbackAgentId) {
        return {
          managed: true,
          open: { type: "agent", agentId: fallbackAgentId },
          paseoAgentId: fallbackAgentId,
        };
      }
      return {
        managed: true,
        open: { type: "screen", screenId: "overview" },
      };
    }

    return { managed: false };
  };

  const handleNotificationResult = (
    result: PluginNotificationSendResult,
    auditId: number,
  ): void => {
    switch (result.status) {
      case "sent":
        stats.sent += 1;
        break;
      case "suppressed":
        // User is already focused on the agent; key remains free for subsequent alerts.
        stats.suppressed += 1;
        break;
      case "deduplicated":
        stats.deduplicated += 1;
        break;
      case "rate_limited":
        stats.rateLimited += 1;
        logWarn(
          `[grimsel] Notification for deny audit #${auditId} was rate-limited by Paseo.`,
        );
        break;
      default: {
        const exhaustiveCheck: never = result;
        void exhaustiveCheck;
      }
    }
  };

  const handleDenyDecision = async (record: DecisionAuditRecord): Promise<void> => {
    if (record.decision !== "deny") {
      return;
    }
    if (seenAuditIds.has(record.audit_id)) {
      return;
    }
    markAuditIdSeen(record.audit_id);

    const target = resolveNotificationTarget(record);
    if (!target.managed) {
      return;
    }

    const title = truncateText(`Grimsel blocked ${record.action}`, 120);
    const body = buildDenyNotificationBody(record);
    const resolvedPaseoAgentId =
      target.open?.type === "agent" ? target.open.agentId : target.paseoAgentId;
    const resolvedWorkspaceId =
      target.workspaceId ??
      (target.open?.type === "workspace" ? target.open.workspaceId : undefined);

    try {
      const result = await options.notifications.send({
        title,
        body,
        key: `deny:${record.audit_id}`,
        ...(target.open ? { open: target.open } : {}),
        data: {
          auditId: record.audit_id,
          grimselAgentId: truncateText(record.agent_id, 128),
          groupId: truncateText(record.group_id, 128),
          action: truncateText(record.action, 64),
          policies: record.determining_policies.slice(0, 5).map((p) => truncateText(p, 64)),
          ...(resolvedPaseoAgentId
            ? { paseoAgentId: truncateText(resolvedPaseoAgentId, 128) }
            : {}),
          ...(resolvedWorkspaceId
            ? { workspaceId: truncateText(resolvedWorkspaceId, 128) }
            : {}),
        },
      });
      handleNotificationResult(result, record.audit_id);
    } catch (err) {
      stats.sendErrors += 1;
      logWarn(
        `[grimsel] Failed to dispatch Paseo notification for deny audit #${record.audit_id}: ${
          err instanceof Error ? err.message : String(err)
        }`,
      );
    }
  };

  const backfillMissedDenies = async (
    client: GrimselClient,
    lastConfirmedId: number,
    laggedLastAuditId: number,
    signal: AbortSignal,
    secrets: readonly (string | null | undefined)[],
  ): Promise<void> => {
    const missedById = new Map<number, DecisionAuditRecord>();
    let cursor: number | undefined;
    let pages = 0;

    try {
      while (!signal.aborted && pages < MAX_LAGGED_RESYNC_PAGES) {
        pages += 1;
        const page = await client.queryAudit(
          {
            decision: "deny",
            limit: LAGGED_RESYNC_PAGE_LIMIT,
            cursor,
          },
          signal,
        );
        if (signal.aborted || page.items.length === 0) {
          break;
        }

        let reachedConfirmedBoundary = false;
        for (const item of page.items) {
          if (item.audit_id <= lastConfirmedId) {
            reachedConfirmedBoundary = true;
            continue;
          }
          if (!seenAuditIds.has(item.audit_id) && !missedById.has(item.audit_id)) {
            missedById.set(item.audit_id, item);
          }
        }

        if (
          reachedConfirmedBoundary ||
          page.next_cursor == null ||
          page.next_cursor === cursor
        ) {
          break;
        }
        cursor = page.next_cursor;
      }

      const orderedMissed = Array.from(missedById.values()).sort(
        (a, b) => a.audit_id - b.audit_id,
      );
      let maxProcessedId = Math.max(lastConfirmedId, laggedLastAuditId);
      for (const rec of orderedMissed) {
        if (signal.aborted) {
          break;
        }
        maxProcessedId = Math.max(maxProcessedId, rec.audit_id);
        await handleDenyDecision(rec);
      }

      const nextId = Math.max(lastEventId ?? 0, maxProcessedId);
      lastEventId = nextId;
      stats.lastEventId = nextId;
    } catch (err) {
      if (signal.aborted) {
        return;
      }
      const safeMsg = redactSecrets(
        err instanceof Error ? err.message : String(err),
        secrets,
      );
      logWarn(`[grimsel] Failed to backfill missed deny audit records after lag: ${safeMsg}`);
    }
  };

  const triggerRestart = (): void => {
    if (cycleController && !cycleController.signal.aborted) {
      cycleController.abort();
    }
  };

  const runLoop = async (): Promise<void> => {
    let backoffMs = initialBackoffMs;

    while (!stopped) {
      const controller = new AbortController();
      cycleController = controller;

      let shouldBackoff = true;
      let adminToken: string | null = null;

      try {
        const settings = await options.settingsService.getEffectiveSettings({ failClosed: false });
        if (stopped) {
          break;
        }
        if (controller.signal.aborted) {
          shouldBackoff = false;
          backoffMs = initialBackoffMs;
          continue;
        }

        if (!settings.notifyOnDeny) {
          // Wait quietly until settings or token change (or watcher stops).
          backoffMs = initialBackoffMs;
          shouldBackoff = false;
          await waitUntilSignal(controller.signal);
          continue;
        }

        const normalizedUrl = normalizeBaseUrl(settings.dboxUrl);
        if (lastConnectedUrl !== null && lastConnectedUrl !== normalizedUrl) {
          // Different Grimsel endpoint: reset Last-Event-ID cursor and dedup state.
          lastEventId = null;
          stats.lastEventId = null;
          seenAuditIds.clear();
        }
        lastConnectedUrl = normalizedUrl;

        const tokenRead = options.secretStore.readAdminToken();
        adminToken = tokenRead.token;

        const client = createClient({
          baseUrl: normalizedUrl,
          token: adminToken,
        });

        await client.openAuditStream(
          {
            decision: "deny",
            lastEventId: lastEventId ?? undefined,
          },
          {
            onOpen: () => {
              backoffMs = initialBackoffMs;
            },
            onDecision: async (record, eventId) => {
              const parsedId =
                eventId && /^\d+$/.test(eventId) ? Number(eventId) : record.audit_id;
              const nextId = Math.max(lastEventId ?? 0, record.audit_id, parsedId);
              lastEventId = nextId;
              stats.lastEventId = nextId;
              await handleDenyDecision(record);
            },
            onLagged: async (payload) => {
              const lastConfirmedId = lastEventId ?? 0;
              if (payload.resync_required) {
                await backfillMissedDenies(
                  client,
                  lastConfirmedId,
                  payload.last_audit_id,
                  controller.signal,
                  adminToken ? [adminToken] : [],
                );
              } else {
                const nextId = Math.max(lastEventId ?? 0, payload.last_audit_id);
                lastEventId = nextId;
                stats.lastEventId = nextId;
              }
            },
            onParseError: (err) => {
              logWarn(`[grimsel] Audit watcher SSE parse warning: ${err.message}`);
            },
          },
          controller.signal,
        );
      } catch (err) {
        if (!stopped && !controller.signal.aborted) {
          const safeMsg = redactSecrets(
            err instanceof Error ? err.message : String(err),
            adminToken ? [adminToken] : [],
          );
          logWarn(`[grimsel] Audit watcher stream error (reconnecting): ${safeMsg}`);
        }
      } finally {
        if (cycleController === controller) {
          cycleController = null;
        }
      }

      if (stopped) {
        break;
      }

      if (controller.signal.aborted) {
        // Explicit restart due to settings/adminToken update: reconnect immediately with fresh backoff.
        backoffMs = initialBackoffMs;
        continue;
      }

      if (shouldBackoff) {
        stats.reconnectCount += 1;
        const sleepController = new AbortController();
        cycleController = sleepController;
        const completed = await waitWithCancel(backoffMs, sleepController.signal);
        if (cycleController === sleepController) {
          cycleController = null;
        }
        if (stopped) {
          break;
        }
        if (!completed) {
          // Woken up early by restart()
          backoffMs = initialBackoffMs;
        } else {
          backoffMs = Math.min(maxBackoffMs, backoffMs * 2);
        }
      }
    }
  };

  return {
    start(): void {
      if (started || stopped) {
        return;
      }
      started = true;
      unsubSettings = options.settingsService.subscribe(() => {
        triggerRestart();
      });
      unsubSecret = options.secretStore.subscribe(() => {
        triggerRestart();
      });
      loopPromise = runLoop();
    },

    restart(): void {
      if (!started || stopped) {
        return;
      }
      triggerRestart();
    },

    async stop(): Promise<void> {
      stopped = true;
      if (unsubSettings) {
        unsubSettings();
        unsubSettings = null;
      }
      if (unsubSecret) {
        unsubSecret();
        unsubSecret = null;
      }
      if (cycleController && !cycleController.signal.aborted) {
        cycleController.abort();
      }
      if (loopPromise) {
        await loopPromise;
        loopPromise = null;
      }
    },

    getStats(): AuditWatcherStats {
      return { ...stats };
    },
  };
}
