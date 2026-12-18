import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { buildGrimselConversationId, normalizeBaseUrl } from "../shared/identity";
import { buildGrimselBoxDir } from "./launchWrap";
import { redactSecrets, type SecretStore } from "./secretStore";
import type { SettingsService } from "./settings";
import {
  createGrimselClient,
  GrimselApiError,
  type GrimselClient,
  type GrimselClientOptions,
  type GrimselKeyInfo,
  type RegistryAgentEntry,
} from "./grimselClient";

export type TrackedEntityKind = "agent" | "terminal" | "command";

export interface TrackedTokenRecord {
  key: string;
  kind: TrackedEntityKind;
  entityId: string;
  paseoAgentId?: string;
  workspaceId: string | null;
  provider?: string;
  tokenId: string;
  grimselAgentId: string;
  groupId: string;
  conversationId: string;
  boxDir: string;
  ambient: boolean;
  roles?: string[];
  createdAtNs: number;
  expiresAtNs: number | null;
  note: string;
  pendingRevoke?: boolean;
}

export interface EnsureAgentTokenParams {
  paseoAgentId: string;
  workspaceId: string | null;
  provider: string;
  grimselAgentId: string;
  groupId: string;
  conversationId: string;
  boxDir: string;
  ambient: boolean;
  roles?: string[];
  /**
   * Whether to check and enroll missing dynamic agents in the World Registry on launch.
   * Defaults to `true` for foreground launches and MUST be `false` for background key renewal
   * so renewal never modifies operator-managed registry entries.
   */
  enrollRegistry?: boolean;
  /**
   * Whether to immediately revoke still-unexpired superseded keys after minting a replacement.
   * Defaults to `false` (non-destructive overlap renewal) for all ordinary launches, reopens,
   * and background renewals so live running sandbox processes keep operating until natural TTL expiry.
   * Set to `true` only for explicit administrative invalidation.
   */
  revokeSuperseded?: boolean;
  ttlSecs: number;
  stateRoot: string;
}

export interface MintEntityTokenParams {
  kind: "terminal" | "command";
  entityId: string;
  workspaceId: string | null;
  grimselAgentId: string;
  groupId: string;
  conversationId: string;
  boxDir: string;
  ambient: boolean;
  ttlSecs: number;
  note: string;
  stateRoot: string;
}

export interface EnsureTokenResult {
  token: string;
  record: TrackedTokenRecord;
  reused: boolean;
  supersededTokenIds: string[];
}

export interface TokenStoreOptions {
  /** Initial state root directory (updated automatically when settings provide a stateRoot). */
  initialStateRoot?: string;
  /** Runtime config directory where wrapper writes temporary .toml files. */
  runtimeConfigDir?: string;
  /** Optional environment map override (primarily for unit tests). */
  env?: NodeJS.ProcessEnv;
  /** Renewal threshold in milliseconds before expiry (default: 10 minutes). */
  renewalLeadMs?: number;
  /** Clock provider in milliseconds (primarily for unit tests). */
  nowMs?: () => number;
  /** Optional logger for non-secret info messages. */
  info?: (message: string) => void;
  /** Optional logger for non-secret warnings. */
  warn?: (message: string) => void;
}

export interface TokenStore {
  loadFromDisk(stateRoot: string): void;
  reconcileFromGrimsel(client: GrimselClient, stateRoot: string): Promise<void>;
  ensureAgentToken(client: GrimselClient, params: EnsureAgentTokenParams): Promise<EnsureTokenResult>;
  mintEntityToken(client: GrimselClient, params: MintEntityTokenParams): Promise<EnsureTokenResult>;
  revokeForAgent(client: GrimselClient | null, paseoAgentId: string): Promise<{
    revokedTokenIds: string[];
    removedArtifacts: number;
  }>;
  revokeForWorkspace(client: GrimselClient | null, workspaceId: string): Promise<{
    revokedTokenIds: string[];
    removedArtifacts: number;
  }>;
  retryPendingRevokes(client: GrimselClient): Promise<{
    revokedTokenIds: string[];
    remainingPendingCount: number;
  }>;
  renewExpiringAgentTokens(
    client: GrimselClient,
    params: { stateRoot: string; ttlSecs: number },
  ): Promise<{
    renewedAgentIds: string[];
    failedAgentIds: string[];
  }>;
  sweepExpiredTokens(): {
    prunedTokenIds: string[];
    removedArtifacts: number;
  };
  cleanupRuntimeArtifacts(entityId: string): number;
  findByPaseoAgentId(paseoAgentId: string): TrackedTokenRecord | undefined;
  findByGrimselAgentId(grimselAgentId: string): TrackedTokenRecord | undefined;
  findByWorkspaceId(workspaceId: string): TrackedTokenRecord[];
  listTracked(): TrackedTokenRecord[];
  getActiveCount(): number;
  getPendingRevokeCount(): number;
  markTokenRevoked(tokenId: string): void;
  clearEphemeralSecrets(): void;
}

interface PersistedTokenMapFile {
  version: 1;
  records: TrackedTokenRecord[];
}

const TOKEN_MAP_FILENAME = ".paseo-token-map.json";
const DEFAULT_RUNTIME_CONFIG_DIR = "/tmp/grimsel-box-paseo-configs";
const DEFAULT_RENEWAL_LEAD_MS = 10 * 60 * 1000;
const NS_PER_MS = 1_000_000;

export type RegistryCoverage =
  | { kind: "exact"; entry: RegistryAgentEntry; created?: boolean }
  | { kind: "wildcard"; entry: RegistryAgentEntry }
  | { kind: "none" };

/**
 * Evaluates whether `agentId` is already covered by an exact or prefix-wildcard entry in
 * the World Registry (matching dbox-proto exact-first resolution semantics).
 */
export function findRegistryAgentCoverage(
  agents: readonly RegistryAgentEntry[],
  agentId: string,
): RegistryCoverage {
  const exact = agents.find((entry) => entry.id === agentId);
  if (exact) {
    return { kind: "exact", entry: exact };
  }
  const wildcard = agents.find(
    (entry) =>
      entry.id.length > 1 &&
      entry.id.endsWith("*") &&
      agentId.startsWith(entry.id.slice(0, -1)),
  );
  if (wildcard) {
    return { kind: "wildcard", entry: wildcard };
  }
  return { kind: "none" };
}

/**
 * Separates first-time dynamic agent enrollment from key minting/renewal:
 * - Never overwrites an existing exact operator-managed entry.
 * - Prefers an existing matching wildcard fallback (e.g. `paseo-grimsel-*`) without creating a shadow exact entry.
 * - Only creates a new entry when neither exact nor wildcard covers `agentId`, passing `expected_generation` when known.
 */
async function ensureAgentRegistryEnrollment(
  client: GrimselClient,
  params: {
    agentId: string;
    workspaceId: string;
    roles: string[];
  },
): Promise<RegistryCoverage | null> {
  if (typeof client.listRegistryAgents !== "function") {
    return null;
  }

  const agents = await client.listRegistryAgents();
  if (agents === null) {
    // Legacy server without /v1/registry/agents endpoint.
    return null;
  }

  const coverage = findRegistryAgentCoverage(agents, params.agentId);
  if (coverage.kind === "exact" || coverage.kind === "wildcard") {
    return coverage;
  }

  if (typeof client.upsertRegistryAgent !== "function") {
    return coverage;
  }

  let expectedGeneration: number | undefined;
  if (typeof client.getRegistry === "function") {
    const snapshot = await client.getRegistry();
    if (snapshot) {
      const freshCoverage = findRegistryAgentCoverage(snapshot.agents, params.agentId);
      if (freshCoverage.kind === "exact" || freshCoverage.kind === "wildcard") {
        return freshCoverage;
      }
      expectedGeneration = snapshot.generation;
    }
  }

  try {
    await client.upsertRegistryAgent(params.agentId, params.workspaceId, params.roles, {
      expectedGeneration,
    });
    return {
      kind: "exact",
      created: true,
      entry: {
        id: params.agentId,
        workspace: params.workspaceId,
        roles: params.roles,
      },
    };
  } catch (err) {
    if (err instanceof GrimselApiError && err.status === 409) {
      const refreshed = await client.listRegistryAgents();
      if (refreshed !== null) {
        const afterConflict = findRegistryAgentCoverage(refreshed, params.agentId);
        if (afterConflict.kind === "exact" || afterConflict.kind === "wildcard") {
          return afterConflict;
        }
      }
    }
    throw err;
  }
}

function sanitizeNoteToken(raw: string): string {
  return raw.trim().replace(/\s+/g, "_");
}

export function buildAgentTokenNote(
  paseoAgentId: string,
  workspaceId: string | null,
  provider: string,
): string {
  const safeAgent = sanitizeNoteToken(paseoAgentId);
  const safeWs = workspaceId && workspaceId.trim().length > 0 ? sanitizeNoteToken(workspaceId) : "-";
  const safeProvider = sanitizeNoteToken(provider || "unknown");
  return `paseo:agent=${safeAgent} workspace=${safeWs} provider=${safeProvider}`;
}

export function buildTerminalTokenNote(
  terminalKey: string,
  workspaceId: string,
  source: string,
): string {
  return `paseo:terminal=${sanitizeNoteToken(terminalKey)} workspace=${sanitizeNoteToken(workspaceId)} source=${sanitizeNoteToken(source)}`;
}

export function buildCommandTokenNote(
  commandKey: string,
  workspaceId: string | null,
  purpose: string,
): string {
  const safeWs = workspaceId && workspaceId.trim().length > 0 ? sanitizeNoteToken(workspaceId) : "-";
  return `paseo:command=${sanitizeNoteToken(commandKey)} workspace=${safeWs} purpose=${sanitizeNoteToken(purpose)}`;
}

interface ParsedPaseoNote {
  kind: TrackedEntityKind;
  entityId: string;
  workspaceId: string | null;
  provider?: string;
}

export function parsePaseoTokenNote(note: string | null | undefined): ParsedPaseoNote | null {
  if (!note) {
    return null;
  }
  const parts = note.trim().split(/\s+/);
  if (parts.length === 0) {
    return null;
  }

  let kind: TrackedEntityKind;
  let entityId: string;
  if (parts[0].startsWith("paseo:agent=")) {
    kind = "agent";
    entityId = parts[0].slice("paseo:agent=".length);
  } else if (parts[0].startsWith("paseo:terminal=")) {
    kind = "terminal";
    entityId = parts[0].slice("paseo:terminal=".length);
  } else if (parts[0].startsWith("paseo:command=")) {
    kind = "command";
    entityId = parts[0].slice("paseo:command=".length);
  } else {
    return null;
  }

  if (entityId.length === 0) {
    return null;
  }

  let workspaceId: string | null = null;
  let provider: string | undefined;

  for (let i = 1; i < parts.length; i += 1) {
    const part = parts[i];
    if (part.startsWith("workspace=")) {
      const val = part.slice("workspace=".length);
      workspaceId = val === "-" || val.length === 0 ? null : val;
    } else if (part.startsWith("provider=")) {
      const val = part.slice("provider=".length);
      provider = val.length > 0 ? val : undefined;
    }
  }

  return { kind, entityId, workspaceId, provider };
}

function escapeRegExp(text: string): string {
  return text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

/**
 * Exact UTF-8 byte-level mirror of bash `sanitize_component` in
 * `wrappers/run-paseo-in-grimsel-box.sh:58-74,294`:
 * `LC_ALL=C tr -c 'A-Za-z0-9._-' '_'`, collapse `..` -> `_`, strip leading `.`,
 * truncate to 96 bytes, and return empty string if no ASCII alphanumeric remains.
 */
export function shellSanitizeUtf8(raw: string, maxBytes = 96): string {
  const bytes = Buffer.from(raw, "utf8");
  let safe = "";
  for (let i = 0; i < bytes.length; i += 1) {
    const b = bytes[i];
    const allowed =
      (b >= 0x41 && b <= 0x5a) || // A-Z
      (b >= 0x61 && b <= 0x7a) || // a-z
      (b >= 0x30 && b <= 0x39) || // 0-9
      b === 0x2e || // .
      b === 0x5f || // _
      b === 0x2d; // -
    safe += allowed ? String.fromCharCode(b) : "_";
  }

  while (safe.includes("..")) {
    safe = safe.replace(/\.\./g, "_");
  }
  safe = safe.replace(/^\.+/, "");
  safe = safe.slice(0, maxBytes);
  if (!/[A-Za-z0-9]/.test(safe)) {
    return "";
  }
  return safe;
}

/**
 * Matches ONLY wrapper-generated config filenames of the strict form:
 * `<provider>-<safe_agent_id>-<numeric_pid>.toml`.
 */
export function matchesEntityConfigFilename(filename: string, entityId: string): boolean {
  const safeBytes = shellSanitizeUtf8(entityId, 96);
  if (safeBytes.length === 0) {
    return false;
  }
  const pattern = new RegExp(`^[A-Za-z0-9._-]+-${escapeRegExp(safeBytes)}-[0-9]+\\.toml$`);
  return pattern.test(filename);
}

function normalizePersistedRecord(raw: unknown): TrackedTokenRecord | null {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    return null;
  }
  const obj = raw as Record<string, unknown>;
  const tokenId =
    typeof obj.tokenId === "string"
      ? obj.tokenId
      : typeof obj.keyId === "string"
        ? obj.keyId
        : null;
  const groupId =
    typeof obj.groupId === "string"
      ? obj.groupId
      : typeof obj.workspaceId === "string"
        ? obj.workspaceId
        : null;
  const ambient =
    typeof obj.ambient === "boolean"
      ? obj.ambient
      : typeof obj.requireDelegation === "boolean"
        ? !obj.requireDelegation
        : null;
  if (
    typeof obj.key !== "string" ||
    (obj.kind !== "agent" && obj.kind !== "terminal" && obj.kind !== "command") ||
    typeof obj.entityId !== "string" ||
    tokenId === null ||
    typeof obj.grimselAgentId !== "string" ||
    groupId === null ||
    typeof obj.conversationId !== "string" ||
    typeof obj.boxDir !== "string" ||
    ambient === null ||
    typeof obj.createdAtNs !== "number" ||
    (obj.expiresAtNs !== null && typeof obj.expiresAtNs !== "number") ||
    typeof obj.note !== "string" ||
    (obj.pendingRevoke !== undefined && typeof obj.pendingRevoke !== "boolean")
  ) {
    return null;
  }
  return {
    key: obj.key,
    kind: obj.kind,
    entityId: obj.entityId,
    ...(typeof obj.paseoAgentId === "string" ? { paseoAgentId: obj.paseoAgentId } : {}),
    workspaceId: typeof obj.workspaceId === "string" ? obj.workspaceId : null,
    ...(typeof obj.provider === "string" ? { provider: obj.provider } : {}),
    tokenId,
    grimselAgentId: obj.grimselAgentId,
    groupId,
    conversationId: obj.conversationId,
    boxDir: obj.boxDir,
    ambient,
    createdAtNs: obj.createdAtNs,
    expiresAtNs: obj.expiresAtNs,
    note: obj.note,
    ...(obj.pendingRevoke ? { pendingRevoke: true } : {}),
  };
}

export function createTokenStore(options: TokenStoreOptions = {}): TokenStore {
  const renewalLeadMs = options.renewalLeadMs ?? DEFAULT_RENEWAL_LEAD_MS;
  const nowMs = options.nowMs ?? (() => Date.now());
  const env = options.env ?? process.env;
  const info = options.info ?? ((msg: string) => console.log(msg));
  const warn = options.warn ?? ((msg: string) => console.warn(msg));
  const resolveRuntimeConfigDir = (): string =>
    options.runtimeConfigDir?.trim() ||
    env.GRIMSEL_BOX_CONFIG_DIR?.trim() ||
    env.GRIMSEL_BOX_RUNTIME_CONFIG_DIR?.trim() ||
    DEFAULT_RUNTIME_CONFIG_DIR;

  // Map from tokenId -> non-secret TrackedTokenRecord
  const recordsByTokenId = new Map<string, TrackedTokenRecord>();
  // Ephemeral in-memory only map: tokenId -> plaintext Agent Key (NEVER persisted or logged!)
  const ephemeralSecrets = new Map<string, string>();
  let activeStateRoot: string | null = options.initialStateRoot
    ? path.resolve(options.initialStateRoot)
    : null;
  let loadedStateRoot: string | null = null;

  const isExpiredOrWithinLead = (record: TrackedTokenRecord, leadMs: number): boolean => {
    if (record.expiresAtNs === null) {
      return false;
    }
    const cutoffNs = (nowMs() + leadMs) * NS_PER_MS;
    return record.expiresAtNs <= cutoffNs;
  };

  const getTokenMapPath = (stateRoot: string): string | null => {
    const trimmed = stateRoot.trim();
    if (!trimmed || !path.isAbsolute(trimmed)) {
      return null;
    }
    return path.join(trimmed, TOKEN_MAP_FILENAME);
  };

  const persistToDisk = (stateRootOverride?: string): void => {
    const targetRoot = stateRootOverride ?? activeStateRoot;
    if (!targetRoot) {
      return;
    }
    const mapPath = getTokenMapPath(targetRoot);
    if (!mapPath) {
      return;
    }

    const parentDir = path.dirname(mapPath);
    // Explicitly strip any extra fields to guarantee no secret ever touches disk.
    const safeRecords: TrackedTokenRecord[] = [];
    for (const record of recordsByTokenId.values()) {
      safeRecords.push({
        key: record.key,
        kind: record.kind,
        entityId: record.entityId,
        ...(record.paseoAgentId ? { paseoAgentId: record.paseoAgentId } : {}),
        workspaceId: record.workspaceId,
        ...(record.provider ? { provider: record.provider } : {}),
        tokenId: record.tokenId,
        grimselAgentId: record.grimselAgentId,
        groupId: record.groupId,
        conversationId: record.conversationId,
        boxDir: record.boxDir,
        ambient: record.ambient,
        createdAtNs: record.createdAtNs,
        expiresAtNs: record.expiresAtNs,
        note: record.note,
        ...(record.pendingRevoke ? { pendingRevoke: true } : {}),
      });
    }

    const payload: PersistedTokenMapFile = {
      version: 1,
      records: safeRecords,
    };

    try {
      fs.mkdirSync(parentDir, { recursive: true, mode: 0o700 });
      fs.chmodSync(parentDir, 0o700);
      const tmpPath = path.join(
        parentDir,
        `${TOKEN_MAP_FILENAME}.${process.pid}.${crypto.randomBytes(6).toString("hex")}.tmp`,
      );
      let fd: number | null = null;
      try {
        fd = fs.openSync(
          tmpPath,
          fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL,
          0o600,
        );
        fs.writeSync(fd, `${JSON.stringify(payload, null, 2)}\n`, undefined, "utf8");
        fs.fsyncSync(fd);
        fs.closeSync(fd);
        fd = null;
        fs.chmodSync(tmpPath, 0o600);
        fs.renameSync(tmpPath, mapPath);
      } catch (innerErr) {
        if (fd !== null) {
          try {
            fs.closeSync(fd);
          } catch {
            // ignore
          }
        }
        try {
          fs.unlinkSync(tmpPath);
        } catch {
          // ignore
        }
        throw innerErr;
      }
    } catch (err) {
      warn(
        `[grimsel] Failed to persist token metadata map: ${
          err instanceof Error ? err.message : String(err)
        }`,
      );
    }
  };

  const loadFromDisk = (stateRoot: string): void => {
    const resolvedRoot = path.resolve(stateRoot);
    activeStateRoot = resolvedRoot;
    if (loadedStateRoot === resolvedRoot) {
      return;
    }
    loadedStateRoot = resolvedRoot;

    const mapPath = getTokenMapPath(resolvedRoot);
    if (!mapPath) {
      return;
    }

    try {
      const stat = fs.lstatSync(mapPath);
      if (!stat.isFile()) {
        return;
      }
      const raw = fs.readFileSync(mapPath, "utf8");
      const parsed = JSON.parse(raw) as unknown;
      if (
        typeof parsed === "object" &&
        parsed !== null &&
        Array.isArray((parsed as PersistedTokenMapFile).records)
      ) {
        for (const item of (parsed as PersistedTokenMapFile).records) {
          const normalized = normalizePersistedRecord(item);
          if (normalized && !recordsByTokenId.has(normalized.tokenId)) {
            recordsByTokenId.set(normalized.tokenId, normalized);
          }
        }
      }
    } catch (err) {
      const code = (err as NodeJS.ErrnoException | null)?.code;
      if (code !== "ENOENT") {
        warn(
          `[grimsel] Failed to load persisted token metadata map: ${
            err instanceof Error ? err.message : String(err)
          }`,
        );
      }
    }
  };

  const buildRecordFromServerInfo = (
    infoItem: GrimselKeyInfo,
    parsedNote: ParsedPaseoNote,
    stateRoot: string,
    pendingRevoke?: boolean,
  ): TrackedTokenRecord => {
    const key =
      parsedNote.kind === "agent"
        ? `agent:${parsedNote.entityId}`
        : `${parsedNote.kind}:${parsedNote.entityId}:${infoItem.key_id}`;

    return {
      key,
      kind: parsedNote.kind,
      entityId: parsedNote.entityId,
      ...(parsedNote.kind === "agent" ? { paseoAgentId: parsedNote.entityId } : {}),
      workspaceId: parsedNote.workspaceId,
      ...(parsedNote.provider ? { provider: parsedNote.provider } : {}),
      tokenId: infoItem.key_id,
      grimselAgentId: infoItem.agent_id,
      groupId: infoItem.workspace_id || infoItem.group_id,
      conversationId: buildGrimselConversationId(parsedNote.workspaceId, parsedNote.entityId),
      boxDir: buildGrimselBoxDir(stateRoot, parsedNote.entityId),
      ambient: !infoItem.require_delegation,
      createdAtNs: infoItem.created_at_ns,
      expiresAtNs: infoItem.expires_at_ns ?? null,
      note: infoItem.note ?? "",
      ...(pendingRevoke ? { pendingRevoke: true } : {}),
    };
  };

  const syncFromServerKeyList = (keys: GrimselKeyInfo[], stateRoot: string): void => {
    loadFromDisk(stateRoot);
    const serverStatusById = new Map<string, GrimselKeyInfo>();
    for (const item of keys) {
      serverStatusById.set(item.key_id, item);
    }

    let changed = false;

    // Prune locally tracked records (including pendingRevoke) once server marks them non-active.
    for (const [tokenId] of Array.from(recordsByTokenId.entries())) {
      const serverInfo = serverStatusById.get(tokenId);
      if (serverInfo && (serverInfo.revoked || serverInfo.status !== "active")) {
        recordsByTokenId.delete(tokenId);
        ephemeralSecrets.delete(tokenId);
        changed = true;
      }
    }

    // Reconcile active Paseo keys from server notes (covers plugin reloads).
    for (const item of keys) {
      if (item.revoked || item.status !== "active") {
        continue;
      }
      const parsedNote = parsePaseoTokenNote(item.note);
      if (!parsedNote) {
        continue;
      }
      // Do not overwrite an existing local record (especially pendingRevoke: true).
      if (recordsByTokenId.has(item.key_id)) {
        continue;
      }

      const record = buildRecordFromServerInfo(item, parsedNote, stateRoot);
      recordsByTokenId.set(item.key_id, record);
      changed = true;
    }

    if (changed) {
      persistToDisk(stateRoot);
    }
  };

  const reconcileFromGrimsel = async (client: GrimselClient, stateRoot: string): Promise<void> => {
    loadFromDisk(stateRoot);
    const resp = await client.listKeys();
    syncFromServerKeyList(resp.keys, stateRoot);
  };

  const revokeTokenBestEffort = async (client: GrimselClient, tokenId: string): Promise<boolean> => {
    try {
      await client.revokeKey(tokenId);
      return true;
    } catch (err) {
      if (err instanceof GrimselApiError && err.status === 404) {
        return true;
      }
      warn(
        `[grimsel] Failed to revoke Agent Key ${tokenId}: ${
          err instanceof Error ? err.message : String(err)
        }`,
      );
      return false;
    }
  };

  const hasRemainingTrackedEntity = (entityId: string): boolean => {
    for (const record of recordsByTokenId.values()) {
      if (record.entityId === entityId && !record.pendingRevoke) {
        return true;
      }
    }
    return false;
  };

  const findRecordsForAgent = (
    paseoAgentId: string,
    includePendingRevoke = false,
  ): TrackedTokenRecord[] => {
    const matches: TrackedTokenRecord[] = [];
    for (const record of recordsByTokenId.values()) {
      if (record.kind === "agent" && record.paseoAgentId === paseoAgentId) {
        if (!includePendingRevoke && record.pendingRevoke) {
          continue;
        }
        matches.push(record);
      }
    }
    return matches.sort((a, b) => b.createdAtNs - a.createdAtNs);
  };

  const ensureAgentToken = async (
    client: GrimselClient,
    params: EnsureAgentTokenParams,
  ): Promise<EnsureTokenResult> => {
    loadFromDisk(params.stateRoot);
    const existingRecords = findRecordsForAgent(params.paseoAgentId, false);
    const isDynamicPaseoAgent = params.grimselAgentId.startsWith("paseo-grimsel-");
    const explicitRoles =
      params.roles && params.roles.length > 0
        ? params.roles.map((r) => r.trim()).filter((r) => r.length > 0)
        : [];
    const defaultDynamicRoles = isDynamicPaseoAgent ? ["coder"] : [];
    const initialRequestedRoles =
      explicitRoles.length > 0 ? explicitRoles : defaultDynamicRoles;
    const rolesSignature = explicitRoles.join(",");

    // Check if the newest existing token is reusable (in-memory secret present, matching identity/ambient/roles, >lead left).
    const newest = existingRecords[0];
    if (newest) {
      const cachedSecret = ephemeralSecrets.get(newest.tokenId);
      const newestRolesSignature = (newest.roles ?? []).join(",");
      const identityMatches =
        newest.grimselAgentId === params.grimselAgentId &&
        newest.groupId === params.groupId &&
        newest.ambient === params.ambient &&
        (!rolesSignature || newestRolesSignature === rolesSignature);
      if (
        cachedSecret &&
        identityMatches &&
        !isExpiredOrWithinLead(newest, renewalLeadMs)
      ) {
        return {
          token: cachedSecret,
          record: newest,
          reused: true,
          supersededTokenIds: [],
        };
      }
    }

    // Separate enrollment from key renewal:
    // - Background renewal (`enrollRegistry === false`) NEVER reads or writes registry entries.
    // - Foreground launch checks registry coverage first, preserves exact operator entries untouched,
    //   prefers existing wildcard fallbacks (`paseo-grimsel-*`), and only creates a generation-checked
    //   entry when neither exact nor wildcard covers `grimselAgentId`.
    let enrollmentCoverage: RegistryCoverage | null = null;
    if (
      params.enrollRegistry !== false &&
      isDynamicPaseoAgent &&
      initialRequestedRoles.length > 0
    ) {
      enrollmentCoverage = await ensureAgentRegistryEnrollment(client, {
        agentId: params.grimselAgentId,
        workspaceId: params.groupId,
        roles: initialRequestedRoles,
      });
    }

    // If an operator already manages an exact registry entry for this agent and the caller did not
    // request an explicit role narrowing, avoid narrowing away operator-assigned roles on the key.
    const preservedOperatorExact =
      enrollmentCoverage?.kind === "exact" &&
      !enrollmentCoverage.created &&
      params.enrollRegistry !== false;
    const keyRoles =
      explicitRoles.length > 0
        ? explicitRoles
        : preservedOperatorExact
          ? []
          : defaultDynamicRoles;

    const note = buildAgentTokenNote(params.paseoAgentId, params.workspaceId, params.provider);
    const minted = await client.createKey({
      agent_id: params.grimselAgentId,
      workspace_id: params.groupId,
      require_delegation: !params.ambient,
      ...(keyRoles.length > 0 ? { roles: keyRoles } : {}),
      ttl_secs: params.ttlSecs,
      note,
    });

    const effectiveRoles =
      minted.roles.length > 0 ? minted.roles : keyRoles.length > 0 ? keyRoles : undefined;
    const newRecord: TrackedTokenRecord = {
      key: `agent:${params.paseoAgentId}`,
      kind: "agent",
      entityId: params.paseoAgentId,
      paseoAgentId: params.paseoAgentId,
      workspaceId: params.workspaceId,
      provider: params.provider,
      tokenId: minted.key_id,
      grimselAgentId: minted.agent_id,
      groupId: minted.workspace_id || minted.group_id,
      conversationId: params.conversationId,
      boxDir: params.boxDir,
      ambient: !minted.require_delegation,
      ...(effectiveRoles ? { roles: effectiveRoles } : {}),
      createdAtNs: minted.created_at_ns,
      expiresAtNs: minted.expires_at_ns ?? null,
      note,
    };

    recordsByTokenId.set(newRecord.tokenId, newRecord);
    ephemeralSecrets.set(newRecord.tokenId, minted.key);

    // Non-destructive overlap renewal is the default for ALL ordinary launches, reopens,
    // daemon restarts, and background renewals (`revokeSuperseded !== true`):
    // still-unexpired predecessor keys remain valid until natural TTL expiry so already-running
    // sandbox processes keep operating uninterrupted. Explicit immediate revocation happens
    // only on administrative actions (`revokeForAgent`, `revokeForWorkspace`, or `revokeSuperseded: true`).
    const shouldRevokeSuperseded = params.revokeSuperseded === true;
    const supersededTokenIds: string[] = [];
    for (const old of existingRecords) {
      if (old.tokenId === newRecord.tokenId) {
        continue;
      }
      ephemeralSecrets.delete(old.tokenId);
      supersededTokenIds.push(old.tokenId);
      if (!shouldRevokeSuperseded) {
        if (old.expiresAtNs !== null && isExpiredOrWithinLead(old, 0)) {
          recordsByTokenId.delete(old.tokenId);
        }
        continue;
      }
      const revoked = await revokeTokenBestEffort(client, old.tokenId);
      if (revoked) {
        recordsByTokenId.delete(old.tokenId);
      } else {
        recordsByTokenId.set(old.tokenId, { ...old, pendingRevoke: true });
      }
    }

    persistToDisk(params.stateRoot);

    return {
      token: minted.key,
      record: newRecord,
      reused: false,
      supersededTokenIds,
    };
  };

  const mintEntityToken = async (
    client: GrimselClient,
    params: MintEntityTokenParams,
  ): Promise<EnsureTokenResult> => {
    loadFromDisk(params.stateRoot);
    const minted = await client.createKey({
      agent_id: params.grimselAgentId,
      workspace_id: params.groupId,
      require_delegation: !params.ambient,
      ttl_secs: params.ttlSecs,
      note: params.note,
    });

    const record: TrackedTokenRecord = {
      key: `${params.kind}:${params.entityId}:${minted.key_id}`,
      kind: params.kind,
      entityId: params.entityId,
      workspaceId: params.workspaceId,
      tokenId: minted.key_id,
      grimselAgentId: minted.agent_id,
      groupId: minted.workspace_id || minted.group_id,
      conversationId: params.conversationId,
      boxDir: params.boxDir,
      ambient: !minted.require_delegation,
      createdAtNs: minted.created_at_ns,
      expiresAtNs: minted.expires_at_ns ?? null,
      note: params.note,
    };

    recordsByTokenId.set(record.tokenId, record);
    ephemeralSecrets.set(record.tokenId, minted.key);
    persistToDisk(params.stateRoot);

    return {
      token: minted.key,
      record,
      reused: false,
      supersededTokenIds: [],
    };
  };

  const cleanupRuntimeArtifacts = (entityId: string): number => {
    const configDir = resolveRuntimeConfigDir();
    if (!configDir || !path.isAbsolute(configDir)) {
      return 0;
    }

    let entries: string[];
    try {
      entries = fs.readdirSync(configDir);
    } catch (err) {
      const code = (err as NodeJS.ErrnoException | null)?.code;
      if (code === "ENOENT") {
        return 0;
      }
      warn(
        `[grimsel] Failed to scan runtime config dir ${configDir}: ${
          err instanceof Error ? err.message : String(err)
        }`,
      );
      return 0;
    }

    let removed = 0;
    for (const name of entries) {
      if (!matchesEntityConfigFilename(name, entityId)) {
        continue;
      }
      const fullPath = path.join(configDir, name);
      try {
        const stat = fs.lstatSync(fullPath);
        if (!stat.isFile()) {
          continue;
        }
        fs.unlinkSync(fullPath);
        removed += 1;
      } catch (err) {
        const code = (err as NodeJS.ErrnoException | null)?.code;
        if (code !== "ENOENT") {
          warn(
            `[grimsel] Failed to remove runtime config artifact ${fullPath}: ${
              err instanceof Error ? err.message : String(err)
            }`,
          );
        }
      }
    }
    return removed;
  };

  const revokeForAgent = async (
    client: GrimselClient | null,
    paseoAgentId: string,
  ): Promise<{ revokedTokenIds: string[]; removedArtifacts: number }> => {
    if (activeStateRoot) {
      loadFromDisk(activeStateRoot);
    }
    const recordsToRevoke = new Map<string, TrackedTokenRecord>();
    for (const record of findRecordsForAgent(paseoAgentId, true)) {
      recordsToRevoke.set(record.tokenId, record);
    }

    if (client) {
      try {
        const listResp = await client.listKeys();
        for (const item of listResp.keys) {
          if (item.revoked || item.status !== "active") {
            continue;
          }
          const parsed = parsePaseoTokenNote(item.note);
          if (parsed?.kind === "agent" && parsed.entityId === paseoAgentId) {
            if (!recordsToRevoke.has(item.key_id)) {
              const fallbackRoot = activeStateRoot ?? "/tmp/grimsel-box-paseo-state";
              recordsToRevoke.set(
                item.key_id,
                buildRecordFromServerInfo(item, parsed, fallbackRoot, true),
              );
            }
          }
        }
      } catch {
        // Fall back to locally tracked key IDs if listing fails.
      }
    }

    const revokedTokenIds: string[] = [];
    for (const [tokenId, record] of recordsToRevoke.entries()) {
      ephemeralSecrets.delete(tokenId);
      if (client) {
        const ok = await revokeTokenBestEffort(client, tokenId);
        if (ok) {
          revokedTokenIds.push(tokenId);
          recordsByTokenId.delete(tokenId);
        } else {
          recordsByTokenId.set(tokenId, { ...record, pendingRevoke: true });
        }
      } else {
        recordsByTokenId.set(tokenId, { ...record, pendingRevoke: true });
      }
    }

    if (recordsToRevoke.size > 0) {
      persistToDisk();
    }

    const removedArtifacts = cleanupRuntimeArtifacts(paseoAgentId);
    return { revokedTokenIds, removedArtifacts };
  };

  const revokeForWorkspace = async (
    client: GrimselClient | null,
    workspaceId: string,
  ): Promise<{ revokedTokenIds: string[]; removedArtifacts: number }> => {
    if (activeStateRoot) {
      loadFromDisk(activeStateRoot);
    }
    const recordsToRevoke = new Map<string, TrackedTokenRecord>();
    const entityIdsToClean = new Set<string>();

    for (const record of recordsByTokenId.values()) {
      if (record.workspaceId === workspaceId) {
        recordsToRevoke.set(record.tokenId, record);
        entityIdsToClean.add(record.entityId);
      }
    }

    if (client) {
      try {
        const listResp = await client.listKeys();
        for (const item of listResp.keys) {
          if (item.revoked || item.status !== "active") {
            continue;
          }
          const parsed = parsePaseoTokenNote(item.note);
          if (parsed && parsed.workspaceId === workspaceId) {
            entityIdsToClean.add(parsed.entityId);
            if (!recordsToRevoke.has(item.key_id)) {
              const fallbackRoot = activeStateRoot ?? "/tmp/grimsel-box-paseo-state";
              recordsToRevoke.set(
                item.key_id,
                buildRecordFromServerInfo(item, parsed, fallbackRoot, true),
              );
            }
          }
        }
      } catch {
        // Fall back to locally tracked key IDs if listing fails.
      }
    }

    const revokedTokenIds: string[] = [];
    for (const [tokenId, record] of recordsToRevoke.entries()) {
      ephemeralSecrets.delete(tokenId);
      if (client) {
        const ok = await revokeTokenBestEffort(client, tokenId);
        if (ok) {
          revokedTokenIds.push(tokenId);
          recordsByTokenId.delete(tokenId);
        } else {
          recordsByTokenId.set(tokenId, { ...record, pendingRevoke: true });
        }
      } else {
        recordsByTokenId.set(tokenId, { ...record, pendingRevoke: true });
      }
    }

    if (recordsToRevoke.size > 0) {
      persistToDisk();
    }

    let removedArtifacts = 0;
    for (const entityId of entityIdsToClean) {
      removedArtifacts += cleanupRuntimeArtifacts(entityId);
    }
    return { revokedTokenIds, removedArtifacts };
  };

  const retryPendingRevokes = async (
    client: GrimselClient,
  ): Promise<{ revokedTokenIds: string[]; remainingPendingCount: number }> => {
    if (activeStateRoot) {
      loadFromDisk(activeStateRoot);
    }
    const pending: TrackedTokenRecord[] = [];
    for (const record of recordsByTokenId.values()) {
      if (record.pendingRevoke) {
        pending.push(record);
      }
    }

    const revokedTokenIds: string[] = [];
    let remainingPendingCount = 0;

    for (const record of pending) {
      ephemeralSecrets.delete(record.tokenId);
      const ok = await revokeTokenBestEffort(client, record.tokenId);
      if (ok) {
        recordsByTokenId.delete(record.tokenId);
        revokedTokenIds.push(record.tokenId);
        if (!hasRemainingTrackedEntity(record.entityId)) {
          cleanupRuntimeArtifacts(record.entityId);
        }
      } else {
        remainingPendingCount += 1;
      }
    }

    if (revokedTokenIds.length > 0) {
      persistToDisk();
    }

    return { revokedTokenIds, remainingPendingCount };
  };

  const renewExpiringAgentTokens = async (
    client: GrimselClient,
    params: { stateRoot: string; ttlSecs: number },
  ): Promise<{ renewedAgentIds: string[]; failedAgentIds: string[] }> => {
    loadFromDisk(params.stateRoot);

    const newestByAgent = new Map<string, TrackedTokenRecord>();
    for (const record of recordsByTokenId.values()) {
      if (record.kind !== "agent" || record.pendingRevoke || !record.paseoAgentId) {
        continue;
      }
      const existing = newestByAgent.get(record.paseoAgentId);
      if (!existing || record.createdAtNs > existing.createdAtNs) {
        newestByAgent.set(record.paseoAgentId, record);
      }
    }

    const renewedAgentIds: string[] = [];
    const failedAgentIds: string[] = [];

    for (const [paseoAgentId, record] of newestByAgent.entries()) {
      // Only preemptively renew active tokens that are not yet expired but within lead window.
      if (record.expiresAtNs === null) {
        continue;
      }
      if (isExpiredOrWithinLead(record, 0) || !isExpiredOrWithinLead(record, renewalLeadMs)) {
        continue;
      }

      try {
        const renewed = await ensureAgentToken(client, {
          paseoAgentId,
          workspaceId: record.workspaceId,
          provider: record.provider ?? "agent",
          grimselAgentId: record.grimselAgentId,
          groupId: record.groupId,
          conversationId: record.conversationId,
          boxDir: record.boxDir,
          ambient: record.ambient,
          roles: record.roles,
          enrollRegistry: false,
          revokeSuperseded: false,
          ttlSecs: params.ttlSecs,
          stateRoot: params.stateRoot,
        });
        renewedAgentIds.push(paseoAgentId);
        info(
          `[grimsel] Preemptively renewed Agent Key for agent ${paseoAgentId} (keyId=${renewed.record.tokenId}); previous unexpired key will remain valid until natural TTL expiry while subsequent launches use the newly minted key.`,
        );
      } catch (err) {
        failedAgentIds.push(paseoAgentId);
        warn(
          `[grimsel] Failed to preemptively renew Agent Key for agent ${paseoAgentId}: ${
            err instanceof Error ? err.message : String(err)
          }`,
        );
      }
    }

    return { renewedAgentIds, failedAgentIds };
  };

  const sweepExpiredTokens = (): { prunedTokenIds: string[]; removedArtifacts: number } => {
    if (activeStateRoot) {
      loadFromDisk(activeStateRoot);
    }
    const prunedTokenIds: string[] = [];
    const entitiesToClean = new Set<string>();

    for (const [tokenId, record] of Array.from(recordsByTokenId.entries())) {
      if (record.pendingRevoke) {
        continue;
      }
      if (record.expiresAtNs !== null && isExpiredOrWithinLead(record, 0)) {
        recordsByTokenId.delete(tokenId);
        ephemeralSecrets.delete(tokenId);
        prunedTokenIds.push(tokenId);
        if (record.kind === "terminal" || record.kind === "command") {
          entitiesToClean.add(record.entityId);
        }
      }
    }

    let removedArtifacts = 0;
    for (const entityId of entitiesToClean) {
      if (!hasRemainingTrackedEntity(entityId)) {
        removedArtifacts += cleanupRuntimeArtifacts(entityId);
      }
    }

    if (prunedTokenIds.length > 0) {
      persistToDisk();
    }

    return { prunedTokenIds, removedArtifacts };
  };

  const findByPaseoAgentId = (paseoAgentId: string): TrackedTokenRecord | undefined => {
    return findRecordsForAgent(paseoAgentId, false)[0];
  };

  const findByGrimselAgentId = (grimselAgentId: string): TrackedTokenRecord | undefined => {
    let best: TrackedTokenRecord | undefined;
    for (const record of recordsByTokenId.values()) {
      if (record.pendingRevoke) {
        continue;
      }
      if (record.grimselAgentId === grimselAgentId) {
        if (!best || record.createdAtNs > best.createdAtNs) {
          best = record;
        }
      }
    }
    return best;
  };

  const findByWorkspaceId = (workspaceId: string): TrackedTokenRecord[] => {
    const matches: TrackedTokenRecord[] = [];
    for (const record of recordsByTokenId.values()) {
      if (record.pendingRevoke) {
        continue;
      }
      if (record.workspaceId === workspaceId) {
        matches.push(record);
      }
    }
    return matches;
  };

  const listTracked = (): TrackedTokenRecord[] => {
    return Array.from(recordsByTokenId.values());
  };

  const getActiveCount = (): number => {
    let count = 0;
    for (const record of recordsByTokenId.values()) {
      if (!record.pendingRevoke && !isExpiredOrWithinLead(record, 0)) {
        count += 1;
      }
    }
    return count;
  };

  const getPendingRevokeCount = (): number => {
    let count = 0;
    for (const record of recordsByTokenId.values()) {
      if (record.pendingRevoke) {
        count += 1;
      }
    }
    return count;
  };

  const markTokenRevoked = (tokenId: string): void => {
    const existed = recordsByTokenId.delete(tokenId);
    ephemeralSecrets.delete(tokenId);
    if (existed) {
      persistToDisk();
    }
  };

  const clearEphemeralSecrets = (): void => {
    ephemeralSecrets.clear();
  };

  if (activeStateRoot) {
    loadFromDisk(activeStateRoot);
  }

  return {
    loadFromDisk,
    reconcileFromGrimsel,
    ensureAgentToken,
    mintEntityToken,
    revokeForAgent,
    revokeForWorkspace,
    retryPendingRevokes,
    renewExpiringAgentTokens,
    sweepExpiredTokens,
    cleanupRuntimeArtifacts,
    findByPaseoAgentId,
    findByGrimselAgentId,
    findByWorkspaceId,
    listTracked,
    getActiveCount,
    getPendingRevokeCount,
    markTokenRevoked,
    clearEphemeralSecrets,
  };
}

export interface TokenMaintenanceOptions {
  settingsService: SettingsService;
  secretStore: SecretStore;
  tokenStore: TokenStore;
  createClient?: (options: GrimselClientOptions) => GrimselClient;
  intervalMs?: number;
  initialRetryBackoffMs?: number;
  maxRetryBackoffMs?: number;
  logger?: {
    info?: (message: string) => void;
    warn?: (message: string) => void;
  };
}

export interface TokenMaintenance {
  start(): void;
  triggerNow(): void;
  stop(): Promise<void>;
  isReconciled(): boolean;
}

const DEFAULT_MAINTENANCE_INTERVAL_MS = 60_000;
const DEFAULT_INITIAL_RETRY_BACKOFF_MS = 2_000;
const DEFAULT_MAX_RETRY_BACKOFF_MS = 60_000;

function sleepAbortable(ms: number, signal: AbortSignal): Promise<boolean> {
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

export function createTokenMaintenance(options: TokenMaintenanceOptions): TokenMaintenance {
  const createClient = options.createClient ?? createGrimselClient;
  const intervalMs = options.intervalMs ?? DEFAULT_MAINTENANCE_INTERVAL_MS;
  const initialRetryBackoffMs = options.initialRetryBackoffMs ?? DEFAULT_INITIAL_RETRY_BACKOFF_MS;
  const maxRetryBackoffMs = options.maxRetryBackoffMs ?? DEFAULT_MAX_RETRY_BACKOFF_MS;
  const logWarn = options.logger?.warn ?? ((msg: string) => console.warn(msg));

  let started = false;
  let stopped = false;
  let reconciled = false;
  let lastReconciledEndpointKey: string | null = null;
  let loopPromise: Promise<void> | null = null;
  let sleepController: AbortController | null = null;
  let unsubSettings: (() => void) | null = null;
  let unsubSecret: (() => void) | null = null;

  const wakeLoop = (resetReconciled = false): void => {
    if (resetReconciled) {
      reconciled = false;
    }
    if (sleepController && !sleepController.signal.aborted) {
      sleepController.abort();
    }
  };

  const runLoop = async (): Promise<void> => {
    let retryBackoffMs = initialRetryBackoffMs;

    while (!stopped) {
      let needsRetryBackoff = false;
      let adminToken: string | null = null;

      try {
        const settings = await options.settingsService.getEffectiveSettings({ failClosed: false });
        if (stopped) {
          break;
        }

        options.tokenStore.loadFromDisk(settings.stateRoot);
        options.tokenStore.sweepExpiredTokens();

        const tokenRead = options.secretStore.readAdminToken();
        adminToken = tokenRead.token;

        if (adminToken) {
          const normalizedUrl = normalizeBaseUrl(settings.dboxUrl);
          const endpointKey = `${normalizedUrl}|${settings.stateRoot}`;
          if (lastReconciledEndpointKey !== endpointKey) {
            reconciled = false;
            lastReconciledEndpointKey = endpointKey;
          }

          const client = createClient({
            baseUrl: normalizedUrl,
            token: adminToken,
          });

          if (!reconciled) {
            try {
              await options.tokenStore.reconcileFromGrimsel(client, settings.stateRoot);
              reconciled = true;
            } catch (err) {
              needsRetryBackoff = true;
              const safeMsg = redactSecrets(
                err instanceof Error ? err.message : String(err),
                [adminToken],
              );
              logWarn(
                `[grimsel] Token store reconcile deferred (will retry): ${safeMsg}`,
              );
            }
          }

          if (stopped) {
            break;
          }

          if (options.tokenStore.getPendingRevokeCount() > 0) {
            const retryRes = await options.tokenStore.retryPendingRevokes(client);
            if (retryRes.remainingPendingCount > 0) {
              needsRetryBackoff = true;
            }
          }

          if (stopped) {
            break;
          }

          if (reconciled) {
            const renewRes = await options.tokenStore.renewExpiringAgentTokens(client, {
              stateRoot: settings.stateRoot,
              ttlSecs: settings.defaultTokenTtlSecs,
            });
            if (renewRes.failedAgentIds.length > 0) {
              needsRetryBackoff = true;
            }
          }
        }
      } catch (err) {
        needsRetryBackoff = true;
        const safeMsg = redactSecrets(
          err instanceof Error ? err.message : String(err),
          adminToken ? [adminToken] : [],
        );
        logWarn(`[grimsel] Token maintenance cycle warning: ${safeMsg}`);
      }

      if (stopped) {
        break;
      }

      const waitMs = needsRetryBackoff ? retryBackoffMs : intervalMs;
      if (needsRetryBackoff) {
        retryBackoffMs = Math.min(maxRetryBackoffMs, retryBackoffMs * 2);
      } else {
        retryBackoffMs = initialRetryBackoffMs;
      }

      const controller = new AbortController();
      sleepController = controller;
      const completed = await sleepAbortable(waitMs, controller.signal);
      if (sleepController === controller) {
        sleepController = null;
      }
      if (!completed) {
        // Woken by settings/token change or triggerNow(): retry immediately with fresh backoff.
        retryBackoffMs = initialRetryBackoffMs;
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
        wakeLoop(true);
      });
      unsubSecret = options.secretStore.subscribe(() => {
        wakeLoop(true);
      });
      loopPromise = runLoop();
    },

    triggerNow(): void {
      if (!started || stopped) {
        return;
      }
      wakeLoop(false);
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
      if (sleepController && !sleepController.signal.aborted) {
        sleepController.abort();
      }
      if (loopPromise) {
        await loopPromise;
        loopPromise = null;
      }
    },

    isReconciled(): boolean {
      return reconciled;
    },
  };
}
