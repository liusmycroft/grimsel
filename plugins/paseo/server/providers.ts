import path from "node:path";
import type { PluginServerContext } from "@getpaseo/plugin/server";
import { runAcpProvider } from "@getpaseo/plugin/server/acp";
import type {
  ProviderConnection,
  ProviderInput,
  ProviderRegistration,
  ProviderStatus,
  ProviderStatusRequest,
} from "@getpaseo/plugin/server/provider";
import type { ManagedProviderStatus } from "../shared/contracts";
import {
  MANAGED_GRIMSEL_PROVIDER_SPECS,
  type ManagedGrimselProviderSpec,
} from "../shared/identity";
import type { LaunchStateTracker } from "./launchState";
import { inspectWrapperPath, resolveExecutableOnPath } from "./pairing";
import type { SecretStore } from "./secretStore";
import type { SettingsService } from "./settings";

export const MANAGED_PROVIDER_ICON = "shield.svg";

export interface ManagedProvidersDependencies {
  settingsService: SettingsService;
  secretStore: SecretStore;
  launchStateTracker?: LaunchStateTracker;
  env?: NodeJS.ProcessEnv;
  createAcpRegistration?: typeof runAcpProvider;
}

function tokenizeCommandString(raw: string): string[] {
  const tokens: string[] = [];
  let current = "";
  let quote: "'" | '"' | null = null;
  let escaping = false;

  for (let i = 0; i < raw.length; i += 1) {
    const ch = raw[i];
    if (escaping) {
      current += ch;
      escaping = false;
      continue;
    }
    if (quote === "'") {
      if (ch === "'") {
        quote = null;
      } else {
        current += ch;
      }
      continue;
    }
    if (quote === '"') {
      if (ch === '"') {
        quote = null;
      } else if (ch === "\\") {
        escaping = true;
      } else {
        current += ch;
      }
      continue;
    }
    if (ch === "\\") {
      escaping = true;
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      continue;
    }
    if (/\s/.test(ch)) {
      if (current.length > 0) {
        tokens.push(current);
        current = "";
      }
      continue;
    }
    current += ch;
  }

  if (escaping) {
    current += "\\";
  }
  if (current.length > 0) {
    tokens.push(current);
  }
  return tokens;
}

export function resolveManagedProviderCommand(
  spec: ManagedGrimselProviderSpec,
  env: NodeJS.ProcessEnv = process.env,
): readonly [string, ...string[]] {
  const rawOverride = env[spec.envCommandVar]?.trim();
  if (!rawOverride) {
    return [...spec.defaultCommand] as [string, ...string[]];
  }

  if (rawOverride.startsWith("[")) {
    try {
      const parsed = JSON.parse(rawOverride) as unknown;
      if (
        Array.isArray(parsed) &&
        parsed.length > 0 &&
        parsed.every((item): item is string => typeof item === "string" && item.trim().length > 0)
      ) {
        return [parsed[0].trim(), ...parsed.slice(1).map((part) => part.trim())];
      }
    } catch {
      // Fall through to shell-style tokenization.
    }
  }

  const tokens = tokenizeCommandString(rawOverride);
  if (tokens.length > 0 && tokens[0].trim().length > 0) {
    return [tokens[0], ...tokens.slice(1)];
  }
  return [...spec.defaultCommand] as [string, ...string[]];
}

export function isValidLaunchWrap(
  wrap: readonly string[] | undefined | null,
): wrap is readonly [string, ...string[]] {
  if (!Array.isArray(wrap) || wrap.length === 0) {
    return false;
  }
  const executable = wrap[0];
  if (typeof executable !== "string") {
    return false;
  }
  const trimmed = executable.trim();
  return trimmed.length > 0 && path.isAbsolute(trimmed);
}

/**
 * Fail-closed double defense inside the managed provider itself:
 * even if `agent.open.before` were somehow bypassed or returned no `wrap`,
 * a managed `grimsel-*` provider MUST reject any `session.open` lacking an
 * active launch wrap and never silently downgrade to unwrapped execution.
 */
export function wrapManagedProviderConnection(
  providerId: string,
  inner: ProviderConnection,
  launchStateTracker?: LaunchStateTracker,
): ProviderConnection {
  return {
    get version() {
      return inner.version;
    },
    get capabilities() {
      return inner.capabilities;
    },
    async send(input: ProviderInput): Promise<void> {
      if (input.type === "session.open") {
        if (!isValidLaunchWrap(input.config?.wrap)) {
          const message = `Grimsel fail-closed: managed provider "${providerId}" cannot open session "${input.sessionId}" without a Grimsel Box launch wrap.`;
          launchStateTracker?.recordFailure({
            paseoAgentId: input.sessionId,
            provider: providerId,
            error: message,
          });
          throw new Error(message);
        }
      }
      return inner.send(input);
    },
    onEvent(listener) {
      return inner.onEvent(listener);
    },
    close() {
      return inner.close();
    },
  };
}

export async function checkManagedProviderStatus(
  spec: ManagedGrimselProviderSpec,
  request: ProviderStatusRequest | undefined,
  deps: ManagedProvidersDependencies,
): Promise<ProviderStatus> {
  try {
    const env = deps.env ?? process.env;
    const command = resolveManagedProviderCommand(spec, env);
    const executable = request?.launch?.command?.trim() || command[0];
    const lookupEnv = request?.launch?.env ? { ...env, ...request.launch.env } : env;

    const resolvedCli = resolveExecutableOnPath(executable, lookupEnv);
    if (!resolvedCli) {
      return {
        available: false,
        diagnostic: `ACP CLI "${executable}" not found on PATH for ${spec.label}. Install "${executable}" or override via ${spec.envCommandVar}.`,
      };
    }

    const resolvedConfig = await deps.settingsService.resolveEffectiveConfig({ failClosed: false });
    const wrapperCheck = inspectWrapperPath(resolvedConfig.settings.wrapperPath);
    if (!wrapperCheck.isAbsolute || !wrapperCheck.exists || !wrapperCheck.executable) {
      return {
        available: false,
        diagnostic: `Grimsel Box launcher unavailable (${wrapperCheck.error ?? "wrapperPath not configured"}). Run "grimsel paseo" to auto-pair or configure wrapperPath in Grimsel settings.`,
      };
    }

    if (!resolvedConfig.boxBin.executable) {
      return {
        available: false,
        diagnostic: `Grimsel Box runtime (strands-box) unavailable: ${resolvedConfig.boxBin.error ?? "binary not found"}. Run "grimsel paseo" or set GRIMSEL_BOX_BIN.`,
      };
    }

    const tokenRead = deps.secretStore.readAdminToken();
    if (!tokenRead.token) {
      return {
        available: true,
        diagnostic:
          'Grimsel admin token is not configured yet. Run "grimsel paseo" to auto-pair before starting a session.',
      };
    }

    return { available: true };
  } catch (err) {
    return {
      available: false,
      diagnostic: `Failed to check ${spec.label} prerequisites: ${
        err instanceof Error ? err.message : String(err)
      }`,
    };
  }
}

export async function inspectAllManagedProviders(
  deps: ManagedProvidersDependencies,
): Promise<ManagedProviderStatus[]> {
  const env = deps.env ?? process.env;
  const results = await Promise.all(
    MANAGED_GRIMSEL_PROVIDER_SPECS.map(async (spec): Promise<ManagedProviderStatus> => {
      const command = [...resolveManagedProviderCommand(spec, env)];
      const status = await checkManagedProviderStatus(spec, undefined, deps);
      return {
        id: spec.id,
        label: spec.label,
        command,
        available: status.available,
        diagnostic: status.diagnostic ?? null,
      };
    }),
  );
  return results;
}

export function createManagedProviderRegistrations(
  deps: ManagedProvidersDependencies,
): ProviderRegistration[] {
  const env = deps.env ?? process.env;
  const createAcp = deps.createAcpRegistration ?? runAcpProvider;

  return MANAGED_GRIMSEL_PROVIDER_SPECS.map((spec): ProviderRegistration => {
    const command = resolveManagedProviderCommand(spec, env);
    const baseRegistration = createAcp({
      id: spec.id,
      label: spec.label,
      description: spec.description,
      icon: MANAGED_PROVIDER_ICON,
      command,
    });

    return {
      ...baseRegistration,
      icon: MANAGED_PROVIDER_ICON,
      launchWrap: true,
      async status(request: ProviderStatusRequest): Promise<ProviderStatus> {
        return checkManagedProviderStatus(spec, request, deps);
      },
      async connect(request): Promise<ProviderConnection> {
        const inner = await baseRegistration.connect(request);
        return wrapManagedProviderConnection(spec.id, inner, deps.launchStateTracker);
      },
    };
  });
}

export function registerManagedProviders(
  server: PluginServerContext,
  deps: ManagedProvidersDependencies,
): ProviderRegistration[] {
  const registrations = createManagedProviderRegistrations(deps);
  for (const registration of registrations) {
    server.registerProvider(registration);
  }
  return registrations;
}
