import { defineSettings } from "@getpaseo/plugin";
import { z } from "zod";
import { isValidHttpUrl } from "./identity";

export const GRIMSEL_SETTINGS_SCHEMA_VERSION = 2 as const;
export const DEFAULT_DBOX_URL = "http://127.0.0.1:8080";
export const DEFAULT_WEB_CONSOLE_URL = "http://127.0.0.1:8000";

const optionalHttpUrlSchema = z
  .string()
  .trim()
  .refine((value) => value.length === 0 || isValidHttpUrl(value), {
    message: "Must be empty (auto-discover) or a valid http:// or https:// URL",
  });

export const grimselSettingsSchema = z.object({
  schemaVersion: z.literal(GRIMSEL_SETTINGS_SCHEMA_VERSION).default(GRIMSEL_SETTINGS_SCHEMA_VERSION),
  dboxUrl: optionalHttpUrlSchema.default(""),
  webConsoleUrl: optionalHttpUrlSchema.default(""),
  wrapperPath: z.string().trim().default(""),
  stateRoot: z
    .string()
    .trim()
    .min(1)
    .refine((value) => value.startsWith("/"), {
      message: "Must be an absolute path starting with /",
    })
    .default("/tmp/grimsel-box-paseo-state"),
  groupMode: z.enum(["per-workspace", "fixed"]).default("per-workspace"),
  fixedGroupId: z.string().trim().min(1).default("paseo"),
  defaultTokenTtlSecs: z.number().int().min(60).max(604800).default(86400),
  nonAmbientProviders: z.array(z.string().trim().min(1)).default([]),
  wrapAgents: z.boolean().default(false),
  wrapAllLegacyProviders: z.boolean().default(false),
  legacyWrapMigrationPending: z.boolean().default(false),
  wrapTerminals: z.boolean().default(false),
  wrapCommands: z.boolean().default(false),
  notifyOnDeny: z.boolean().default(true),
});

export type GrimselPluginSettings = z.infer<typeof grimselSettingsSchema>;

export const DEFAULT_GRIMSEL_SETTINGS: GrimselPluginSettings = {
  schemaVersion: GRIMSEL_SETTINGS_SCHEMA_VERSION,
  dboxUrl: "",
  webConsoleUrl: "",
  wrapperPath: "",
  stateRoot: "/tmp/grimsel-box-paseo-state",
  groupMode: "per-workspace",
  fixedGroupId: "paseo",
  defaultTokenTtlSecs: 86400,
  nonAmbientProviders: [],
  wrapAgents: false,
  wrapAllLegacyProviders: false,
  legacyWrapMigrationPending: false,
  wrapTerminals: false,
  wrapCommands: false,
  notifyOnDeny: true,
};

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function migrateOptionalUrl(raw: unknown, v1Default: string): string {
  if (typeof raw !== "string") {
    return "";
  }
  const trimmed = raw.trim();
  if (trimmed.length === 0 || trimmed.replace(/\/+$/, "") === v1Default) {
    return "";
  }
  return isValidHttpUrl(trimmed) ? trimmed : "";
}

/**
 * Migrates v1 Grimsel settings (which defaulted `wrapAgents: true` globally) safely to v2:
 * - Resets global legacy wrapping (`wrapAgents` and `wrapAllLegacyProviders`) to `false`.
 * - Sets `legacyWrapMigrationPending: true` whenever the v1 install had global `wrapAgents` enabled
 *   so upgrading users see an explicit notice pointing to the new independent `grimsel-*` providers
 *   (and can manually re-enable legacy wrapping only if they explicitly choose to).
 */
export function migrateGrimselSettings(raw: unknown, fromVersion: number): GrimselPluginSettings {
  const src = isPlainObject(raw) ? raw : {};

  if (fromVersion >= GRIMSEL_SETTINGS_SCHEMA_VERSION) {
    const parsed = grimselSettingsSchema.safeParse({
      ...DEFAULT_GRIMSEL_SETTINGS,
      ...src,
      schemaVersion: GRIMSEL_SETTINGS_SCHEMA_VERSION,
    });
    return parsed.success ? parsed.data : { ...DEFAULT_GRIMSEL_SETTINGS };
  }

  // In schema v1, `wrapAgents` defaulted to `true`.
  const hadLegacyWrapAgents = src.wrapAgents !== false;

  const stateRootCandidate =
    typeof src.stateRoot === "string" && src.stateRoot.trim().startsWith("/")
      ? src.stateRoot.trim()
      : DEFAULT_GRIMSEL_SETTINGS.stateRoot;

  const groupModeCandidate =
    src.groupMode === "fixed" || src.groupMode === "per-workspace"
      ? src.groupMode
      : DEFAULT_GRIMSEL_SETTINGS.groupMode;

  const fixedGroupIdCandidate =
    typeof src.fixedGroupId === "string" && src.fixedGroupId.trim().length > 0
      ? src.fixedGroupId.trim()
      : DEFAULT_GRIMSEL_SETTINGS.fixedGroupId;

  const ttlCandidate =
    typeof src.defaultTokenTtlSecs === "number" &&
    Number.isInteger(src.defaultTokenTtlSecs) &&
    src.defaultTokenTtlSecs >= 60 &&
    src.defaultTokenTtlSecs <= 604800
      ? src.defaultTokenTtlSecs
      : DEFAULT_GRIMSEL_SETTINGS.defaultTokenTtlSecs;

  const nonAmbientCandidate = Array.isArray(src.nonAmbientProviders)
    ? src.nonAmbientProviders
        .filter((item): item is string => typeof item === "string")
        .map((item) => item.trim())
        .filter((item) => item.length > 0)
    : [];

  return {
    schemaVersion: GRIMSEL_SETTINGS_SCHEMA_VERSION,
    dboxUrl: migrateOptionalUrl(src.dboxUrl, DEFAULT_DBOX_URL),
    webConsoleUrl: migrateOptionalUrl(src.webConsoleUrl, DEFAULT_WEB_CONSOLE_URL),
    wrapperPath: typeof src.wrapperPath === "string" ? src.wrapperPath.trim() : "",
    stateRoot: stateRootCandidate,
    groupMode: groupModeCandidate,
    fixedGroupId: fixedGroupIdCandidate,
    defaultTokenTtlSecs: ttlCandidate,
    nonAmbientProviders: nonAmbientCandidate,
    wrapAgents: false,
    wrapAllLegacyProviders: false,
    legacyWrapMigrationPending: hadLegacyWrapAgents,
    wrapTerminals: src.wrapTerminals === true,
    wrapCommands: src.wrapCommands === true,
    notifyOnDeny: typeof src.notifyOnDeny === "boolean" ? src.notifyOnDeny : true,
  };
}

export const grimselSettings = defineSettings({
  id: "grimsel",
  scope: "host",
  version: GRIMSEL_SETTINGS_SCHEMA_VERSION,
  schema: grimselSettingsSchema,
  migrate: migrateGrimselSettings,
});
