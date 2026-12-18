import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import type { AdminTokenSource } from "../shared/contracts";
import { isValidTokenSecretFormat, readPaseoPairingFile } from "./pairing";

export type { AdminTokenSource };

export interface AdminTokenReadResult {
  token: string | null;
  source: AdminTokenSource;
}

export interface SecretStoreOptions {
  /** Explicit path to the daemon-local 0600 admin token file (primarily for tests). */
  secretFilePath?: string;
  /** Optional env lookup override (primarily for tests). */
  env?: NodeJS.ProcessEnv;
  /** Optional explicit pairing file path override (null disables pairing lookup). */
  pairingFilePath?: string | null;
}

export interface SecretStore {
  getSecretFilePath(): string;
  readAdminToken(): AdminTokenReadResult;
  writeAdminToken(token: string): AdminTokenReadResult;
  subscribe(listener: () => void): () => void;
}

const DEFAULT_PLUGIN_SECRET_REL_PATH = path.join(
  "plugin-data",
  "grimsel",
  "admin-token.secret",
);

/**
 * Matches dbox-server `is_valid_token_secret`: non-empty visible ASCII (0x21..=0x7e).
 */
export function isValidAdminTokenFormat(token: string): boolean {
  return isValidTokenSecretFormat(token);
}

/**
 * Redacts Bearer credentials and any known secret token values from error/log strings.
 */
export function redactSecrets(
  text: string,
  knownSecrets: readonly (string | null | undefined)[] = [],
): string {
  let sanitized = text.replace(/\b(Bearer)\s+[^\s"',;)]+/gi, "$1 [REDACTED]");
  for (const secret of knownSecrets) {
    if (secret && secret.length > 0) {
      sanitized = sanitized.split(secret).join("[REDACTED]");
    }
  }
  return sanitized;
}

export function resolveDefaultSecretFilePath(env: NodeJS.ProcessEnv = process.env): string {
  const envOverride = env.GRIMSEL_PASEO_SECRET_FILE?.trim();
  if (envOverride && envOverride.length > 0) {
    return path.resolve(envOverride);
  }
  const paseoHome = env.PASEO_HOME?.trim();
  const baseDir = paseoHome && paseoHome.length > 0 ? paseoHome : path.join(os.homedir(), ".paseo");
  return path.join(baseDir, DEFAULT_PLUGIN_SECRET_REL_PATH);
}

function readTokenFromSecretFile(filePath: string): string | null {
  try {
    const stat = fs.lstatSync(filePath);
    if (!stat.isFile()) {
      return null;
    }
    const raw = fs.readFileSync(filePath, "utf8").trim();
    return raw.length > 0 ? raw : null;
  } catch (err) {
    const code = (err as NodeJS.ErrnoException | null)?.code;
    if (code === "ENOENT") {
      return null;
    }
    throw new Error(
      `Failed to read Grimsel admin token file at ${filePath}: ${
        err instanceof Error ? err.message : String(err)
      }`,
    );
  }
}

function readTokenFromEnv(env: NodeJS.ProcessEnv): string | null {
  const adminKey = env.GRIMSEL_ADMIN_KEY?.trim();
  if (adminKey && adminKey.length > 0) {
    return adminKey;
  }
  const legacyGrimsel = env.GRIMSEL_ADMIN_TOKEN?.trim();
  if (legacyGrimsel && legacyGrimsel.length > 0) {
    return legacyGrimsel;
  }
  const legacyDbox = env.DBOX_ADMIN_TOKEN?.trim();
  if (legacyDbox && legacyDbox.length > 0) {
    return legacyDbox;
  }
  return null;
}

export function createSecretStore(options: SecretStoreOptions = {}): SecretStore {
  const env = options.env ?? process.env;
  const listeners = new Set<() => void>();

  const getSecretFilePath = (): string => {
    if (options.secretFilePath && options.secretFilePath.trim().length > 0) {
      return path.resolve(options.secretFilePath.trim());
    }
    return resolveDefaultSecretFilePath(env);
  };

  const notifyListeners = (): void => {
    for (const listener of listeners) {
      try {
        listener();
      } catch {
        // Ignore subscriber failures so secret updates remain reliable.
      }
    }
  };

  const readAdminToken = (): AdminTokenReadResult => {
    const filePath = getSecretFilePath();
    const fromFile = readTokenFromSecretFile(filePath);
    if (fromFile !== null) {
      return { token: fromFile, source: "file" };
    }
    const fromEnv = readTokenFromEnv(env);
    if (fromEnv !== null) {
      return { token: fromEnv, source: "env" };
    }
    const pairing = readPaseoPairingFile({
      env: options.env,
      pairingFilePath: options.pairingFilePath,
    });
    const pairingKey = pairing.data?.adminKey ?? pairing.data?.adminToken ?? null;
    if (pairingKey) {
      return { token: pairingKey, source: "pairing" };
    }
    return { token: null, source: "none" };
  };

  const writeAdminToken = (rawToken: string): AdminTokenReadResult => {
    const trimmed = rawToken.trim();
    const filePath = getSecretFilePath();

    if (trimmed.length === 0) {
      try {
        fs.unlinkSync(filePath);
      } catch (err) {
        const code = (err as NodeJS.ErrnoException | null)?.code;
        if (code !== "ENOENT") {
          throw new Error(
            `Failed to remove Grimsel admin token file: ${
              err instanceof Error ? err.message : String(err)
            }`,
          );
        }
      }
      notifyListeners();
      return readAdminToken();
    }

    if (!isValidAdminTokenFormat(trimmed)) {
      throw new Error(
        "Invalid admin token format: token must contain only visible ASCII characters (0x21..=0x7e) with no spaces or newlines.",
      );
    }

    const parentDir = path.dirname(filePath);
    fs.mkdirSync(parentDir, { recursive: true, mode: 0o700 });
    fs.chmodSync(parentDir, 0o700);

    const tmpName = `.admin-token.${process.pid}.${crypto.randomBytes(6).toString("hex")}.tmp`;
    const tmpPath = path.join(parentDir, tmpName);
    let fd: number | null = null;
    try {
      fd = fs.openSync(
        tmpPath,
        fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL,
        0o600,
      );
      fs.writeSync(fd, `${trimmed}\n`, undefined, "utf8");
      fs.fsyncSync(fd);
      fs.closeSync(fd);
      fd = null;
      fs.chmodSync(tmpPath, 0o600);
      fs.renameSync(tmpPath, filePath);
    } catch (err) {
      if (fd !== null) {
        try {
          fs.closeSync(fd);
        } catch {
          // ignore close errors during cleanup
        }
      }
      try {
        fs.unlinkSync(tmpPath);
      } catch {
        // ignore temp unlink errors
      }
      throw new Error(
        `Failed to persist Grimsel admin token file: ${
          err instanceof Error ? err.message : String(err)
        }`,
      );
    }

    notifyListeners();
    return { token: trimmed, source: "file" };
  };

  const subscribe = (listener: () => void): (() => void) => {
    listeners.add(listener);
    return () => {
      listeners.delete(listener);
    };
  };

  return {
    getSecretFilePath,
    readAdminToken,
    writeAdminToken,
    subscribe,
  };
}
