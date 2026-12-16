import type {
  PluginServerContext,
  PluginSettings,
  PluginSettingsState,
} from "@getpaseo/plugin/server";
import type { UrlResolutionSource, WrapperResolutionSource } from "../shared/contracts";
import { isValidHttpUrl } from "../shared/identity";
import {
  DEFAULT_DBOX_URL,
  DEFAULT_GRIMSEL_SETTINGS,
  DEFAULT_WEB_CONSOLE_URL,
  GRIMSEL_SETTINGS_SCHEMA_VERSION,
  grimselSettings,
  type GrimselPluginSettings,
  type grimselSettingsSchema,
} from "../shared/settings";
import {
  discoverRuntimeManifest,
  readPaseoPairingFile,
  resolveBoxBinaryPath,
  type BoxBinaryCheck,
  type RuntimeManifestData,
} from "./pairing";

export type GrimselSettingsHandle = PluginSettings<typeof grimselSettingsSchema>;
export type GrimselSettingsState = PluginSettingsState<typeof grimselSettingsSchema>;

export interface EffectiveSettingsOptions {
  /**
   * When true (default), throws a diagnostic error if settings status is "invalid".
   * When false, falls back to DEFAULT_GRIMSEL_SETTINGS so diagnostic/settings UIs stay usable.
   */
  failClosed?: boolean;
}

export interface SettingsServiceOptions {
  /** Optional env lookup override (primarily for tests). */
  env?: NodeJS.ProcessEnv;
  /** Optional explicit pairing file path override (null disables pairing lookup). */
  pairingFilePath?: string | null;
  /** Optional explicit runtime manifest path override (null disables manifest lookup). */
  runtimeManifestPath?: string | null;
  /** Optional override for system fallback strands-box paths (primarily for tests). */
  systemBoxBinFallbacks?: readonly string[];
}

export interface ResolvedGrimselConfig {
  readonly settings: GrimselPluginSettings;
  readonly dboxUrlSource: UrlResolutionSource;
  readonly webConsoleUrlSource: UrlResolutionSource;
  readonly wrapperSource: WrapperResolutionSource;
  readonly pairingFilePath: string;
  readonly pairingLoaded: boolean;
  readonly pairingError: string | null;
  readonly runtimeManifestPath: string | null;
  readonly runtimeManifest: RuntimeManifestData | null;
  readonly boxBin: BoxBinaryCheck;
}

export interface SettingsService {
  getEffectiveSettings(options?: EffectiveSettingsOptions): Promise<GrimselPluginSettings>;
  resolveEffectiveConfig(options?: EffectiveSettingsOptions): Promise<ResolvedGrimselConfig>;
  readRawState(): Promise<GrimselSettingsState>;
  subscribe(listener: (state: GrimselSettingsState) => void | Promise<void>): () => void;
}

export function mergeWithDefaults(
  values: Partial<GrimselPluginSettings> | undefined,
): GrimselPluginSettings {
  if (!values) {
    return {
      ...DEFAULT_GRIMSEL_SETTINGS,
      nonAmbientProviders: [...DEFAULT_GRIMSEL_SETTINGS.nonAmbientProviders],
    };
  }
  return {
    schemaVersion: GRIMSEL_SETTINGS_SCHEMA_VERSION,
    dboxUrl: values.dboxUrl ?? DEFAULT_GRIMSEL_SETTINGS.dboxUrl,
    webConsoleUrl: values.webConsoleUrl ?? DEFAULT_GRIMSEL_SETTINGS.webConsoleUrl,
    wrapperPath: values.wrapperPath ?? DEFAULT_GRIMSEL_SETTINGS.wrapperPath,
    stateRoot: values.stateRoot ?? DEFAULT_GRIMSEL_SETTINGS.stateRoot,
    groupMode: values.groupMode ?? DEFAULT_GRIMSEL_SETTINGS.groupMode,
    fixedGroupId: values.fixedGroupId ?? DEFAULT_GRIMSEL_SETTINGS.fixedGroupId,
    defaultTokenTtlSecs:
      values.defaultTokenTtlSecs ?? DEFAULT_GRIMSEL_SETTINGS.defaultTokenTtlSecs,
    nonAmbientProviders: Array.isArray(values.nonAmbientProviders)
      ? [...values.nonAmbientProviders]
      : [...DEFAULT_GRIMSEL_SETTINGS.nonAmbientProviders],
    wrapAgents: values.wrapAgents ?? DEFAULT_GRIMSEL_SETTINGS.wrapAgents,
    wrapAllLegacyProviders:
      values.wrapAllLegacyProviders ?? DEFAULT_GRIMSEL_SETTINGS.wrapAllLegacyProviders,
    legacyWrapMigrationPending:
      values.legacyWrapMigrationPending ?? DEFAULT_GRIMSEL_SETTINGS.legacyWrapMigrationPending,
    wrapTerminals: values.wrapTerminals ?? DEFAULT_GRIMSEL_SETTINGS.wrapTerminals,
    wrapCommands: values.wrapCommands ?? DEFAULT_GRIMSEL_SETTINGS.wrapCommands,
    notifyOnDeny: values.notifyOnDeny ?? DEFAULT_GRIMSEL_SETTINGS.notifyOnDeny,
  };
}

function readValidHttpEnv(env: NodeJS.ProcessEnv, names: readonly string[]): string | null {
  for (const name of names) {
    const raw = env[name]?.trim();
    if (raw && raw.length > 0 && isValidHttpUrl(raw)) {
      return raw;
    }
  }
  return null;
}

export function createSettingsService(
  handle: GrimselSettingsHandle,
  serviceOptions: SettingsServiceOptions = {},
): SettingsService {
  const env = serviceOptions.env ?? process.env;

  const resolveEffectiveConfig = async (
    options: EffectiveSettingsOptions = {},
  ): Promise<ResolvedGrimselConfig> => {
    const failClosed = options.failClosed ?? true;
    const state = await handle.read();
    let base: GrimselPluginSettings;
    if (state.status === "invalid") {
      if (failClosed) {
        throw new Error(
          `Grimsel plugin settings are invalid (revision ${state.revision}): ${state.error}`,
        );
      }
      base = mergeWithDefaults(undefined);
    } else {
      base = mergeWithDefaults(state.values);
    }

    const pairing = readPaseoPairingFile({
      env: serviceOptions.env,
      pairingFilePath: serviceOptions.pairingFilePath,
    });

    // Resolve dboxUrl: explicit setting > env > pairing > built-in default
    let resolvedDboxUrl = DEFAULT_DBOX_URL;
    let dboxUrlSource: UrlResolutionSource = "default";
    const explicitDboxUrl = base.dboxUrl.trim();
    if (explicitDboxUrl.length > 0) {
      resolvedDboxUrl = explicitDboxUrl;
      dboxUrlSource = "settings";
    } else {
      const envDboxUrl = readValidHttpEnv(env, ["GRIMSEL_URL", "DBOX_URL"]);
      if (envDboxUrl) {
        resolvedDboxUrl = envDboxUrl;
        dboxUrlSource = "env";
      } else if (pairing.data?.dboxUrl) {
        resolvedDboxUrl = pairing.data.dboxUrl;
        dboxUrlSource = "pairing";
      }
    }

    // Resolve webConsoleUrl: explicit setting > env > pairing > built-in default
    let resolvedWebConsoleUrl = DEFAULT_WEB_CONSOLE_URL;
    let webConsoleUrlSource: UrlResolutionSource = "default";
    const explicitWebUrl = base.webConsoleUrl.trim();
    if (explicitWebUrl.length > 0) {
      resolvedWebConsoleUrl = explicitWebUrl;
      webConsoleUrlSource = "settings";
    } else {
      const envWebUrl = readValidHttpEnv(env, ["GRIMSEL_WEB_CONSOLE_URL"]);
      if (envWebUrl) {
        resolvedWebConsoleUrl = envWebUrl;
        webConsoleUrlSource = "env";
      } else if (pairing.data?.webConsoleUrl) {
        resolvedWebConsoleUrl = pairing.data.webConsoleUrl;
        webConsoleUrlSource = "pairing";
      }
    }

    // Discover runtime manifest (from env, pairing, wrapper dir, or ~/.grimsel/runtimes/current)
    let manifestResult = discoverRuntimeManifest({
      env: serviceOptions.env,
      runtimeManifestPath: serviceOptions.runtimeManifestPath,
      pairingData: pairing.data,
      wrapperPath: base.wrapperPath,
    });

    // Resolve wrapperPath: explicit setting > env > pairing > runtime manifest > none
    let resolvedWrapperPath = "";
    let wrapperSource: WrapperResolutionSource = "none";
    const explicitWrapper = base.wrapperPath.trim();
    const envWrapper = env.GRIMSEL_PASEO_WRAPPER_PATH?.trim() ?? "";
    if (explicitWrapper.length > 0) {
      resolvedWrapperPath = explicitWrapper;
      wrapperSource = "settings";
    } else if (envWrapper.length > 0) {
      resolvedWrapperPath = envWrapper;
      wrapperSource = "env";
    } else if (pairing.data?.wrapperPath) {
      resolvedWrapperPath = pairing.data.wrapperPath;
      wrapperSource = "pairing";
    } else if (manifestResult?.data?.paseoWrapper) {
      resolvedWrapperPath = manifestResult.data.paseoWrapper;
      wrapperSource = "manifest";
    }

    // If wrapperPath came from env/pairing and we haven't loaded a manifest yet, check sibling manifest.
    if (!manifestResult && resolvedWrapperPath.length > 0) {
      manifestResult = discoverRuntimeManifest({
        env: serviceOptions.env,
        runtimeManifestPath: serviceOptions.runtimeManifestPath,
        pairingData: pairing.data,
        wrapperPath: resolvedWrapperPath,
      });
    }

    const boxBin = resolveBoxBinaryPath({
      env: serviceOptions.env,
      runtimeManifest: manifestResult?.data ?? null,
      wrapperPath: resolvedWrapperPath,
      systemFallbackPaths: serviceOptions.systemBoxBinFallbacks,
    });

    return {
      settings: {
        ...base,
        dboxUrl: resolvedDboxUrl,
        webConsoleUrl: resolvedWebConsoleUrl,
        wrapperPath: resolvedWrapperPath,
      },
      dboxUrlSource,
      webConsoleUrlSource,
      wrapperSource,
      pairingFilePath: pairing.path,
      pairingLoaded: pairing.loaded,
      pairingError: pairing.error,
      runtimeManifestPath: manifestResult?.path ?? pairing.data?.runtimeManifestPath ?? null,
      runtimeManifest: manifestResult?.data ?? null,
      boxBin,
    };
  };

  return {
    async readRawState(): Promise<GrimselSettingsState> {
      return handle.read();
    },

    resolveEffectiveConfig,

    async getEffectiveSettings(
      options: EffectiveSettingsOptions = {},
    ): Promise<GrimselPluginSettings> {
      const resolved = await resolveEffectiveConfig(options);
      return resolved.settings;
    },

    subscribe(listener: (state: GrimselSettingsState) => void | Promise<void>): () => void {
      const cleanup = handle.subscribe(listener);
      return () => {
        void Promise.resolve(cleanup()).catch(() => {});
      };
    },
  };
}

export function registerGrimselSettings(
  server: PluginServerContext,
  options?: SettingsServiceOptions,
): SettingsService {
  const handle = server.registerSettings(grimselSettings);
  return createSettingsService(handle, options);
}
