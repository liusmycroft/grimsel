import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { isValidHttpUrl } from "../shared/identity";

export interface PaseoPairingData {
  readonly schemaVersion: 1;
  readonly dboxUrl: string | null;
  readonly webConsoleUrl: string | null;
  readonly adminKey: string | null;
  readonly adminToken: string | null;
  readonly runtimeManifestPath: string | null;
  readonly wrapperPath: string | null;
}

export interface PaseoPairingReadResult {
  readonly path: string;
  readonly loaded: boolean;
  readonly data: PaseoPairingData | null;
  readonly error: string | null;
}

export interface RuntimeManifestData {
  readonly schemaVersion: 1;
  readonly version: string | null;
  readonly os: string | null;
  readonly arch: string | null;
  readonly strandsBoxBin: string | null;
  readonly paseoWrapper: string | null;
  readonly configDir: string | null;
  readonly providerTemplateMap: Readonly<Record<string, string>>;
}

export interface RuntimeManifestReadResult {
  readonly path: string;
  readonly loaded: boolean;
  readonly data: RuntimeManifestData | null;
  readonly error: string | null;
}

export interface DiscoveryOptions {
  readonly env?: NodeJS.ProcessEnv;
  readonly pairingFilePath?: string | null;
  readonly runtimeManifestPath?: string | null;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function isValidTokenSecretFormat(token: string): boolean {
  if (token.length === 0) {
    return false;
  }
  for (let i = 0; i < token.length; i += 1) {
    const code = token.charCodeAt(i);
    if (code < 0x21 || code > 0x7e) {
      return false;
    }
  }
  return true;
}

/**
 * Resolves the home directory for discovery paths.
 * When a caller passes an explicit isolated `env` (e.g. `env: {}` in unit tests),
 * this avoids leaking the host's real `os.homedir()` unless `env.HOME` is set.
 */
export function resolveDiscoveryHomeDir(env?: NodeJS.ProcessEnv): string | null {
  if (!env || env === process.env) {
    const fromEnv = process.env.HOME?.trim();
    return fromEnv && fromEnv.length > 0 ? fromEnv : os.homedir();
  }
  const fromCustomEnv = env.HOME?.trim();
  return fromCustomEnv && fromCustomEnv.length > 0 ? fromCustomEnv : null;
}

export function resolvePairingFilePath(options: DiscoveryOptions = {}): string | null {
  if (options.pairingFilePath === null) {
    return null;
  }
  if (options.pairingFilePath && options.pairingFilePath.trim().length > 0) {
    return path.resolve(options.pairingFilePath.trim());
  }
  const env = options.env ?? process.env;
  const envOverride = env.GRIMSEL_PASEO_PAIRING_FILE?.trim();
  if (envOverride && envOverride.length > 0) {
    return path.resolve(envOverride);
  }
  const homeDir = resolveDiscoveryHomeDir(options.env);
  if (!homeDir) {
    return null;
  }
  return path.join(homeDir, ".grimsel", "paseo-pairing.json");
}

export function resolveDefaultRuntimeManifestPath(options: DiscoveryOptions = {}): string | null {
  if (options.runtimeManifestPath === null) {
    return null;
  }
  if (options.runtimeManifestPath && options.runtimeManifestPath.trim().length > 0) {
    return path.resolve(options.runtimeManifestPath.trim());
  }
  const env = options.env ?? process.env;
  const envOverride = env.GRIMSEL_BOX_RUNTIME_MANIFEST?.trim();
  if (envOverride && envOverride.length > 0) {
    return path.resolve(envOverride);
  }
  const homeDir = resolveDiscoveryHomeDir(options.env);
  if (!homeDir) {
    return null;
  }
  return path.join(homeDir, ".grimsel", "runtimes", "current", "runtime-manifest.json");
}

function readOptionalAbsolutePath(raw: unknown, baseDir?: string): string | null {
  if (typeof raw !== "string") {
    return null;
  }
  const trimmed = raw.trim();
  if (trimmed.length === 0) {
    return null;
  }
  if (path.isAbsolute(trimmed)) {
    return trimmed;
  }
  if (baseDir) {
    return path.resolve(baseDir, trimmed);
  }
  return null;
}

export function readPaseoPairingFile(options: DiscoveryOptions = {}): PaseoPairingReadResult {
  const filePath = resolvePairingFilePath(options);
  if (!filePath) {
    return { path: "", loaded: false, data: null, error: null };
  }

  let rawText: string;
  try {
    const stat = fs.statSync(filePath);
    if (!stat.isFile()) {
      return {
        path: filePath,
        loaded: false,
        data: null,
        error: `Pairing path is not a regular file: ${filePath}`,
      };
    }
    rawText = fs.readFileSync(filePath, "utf8");
  } catch (err) {
    const code = (err as NodeJS.ErrnoException | null)?.code;
    if (code === "ENOENT") {
      return { path: filePath, loaded: false, data: null, error: null };
    }
    return {
      path: filePath,
      loaded: false,
      data: null,
      error: `Failed to read pairing file: ${err instanceof Error ? err.message : String(err)}`,
    };
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(rawText);
  } catch (err) {
    return {
      path: filePath,
      loaded: false,
      data: null,
      error: `Invalid JSON in pairing file: ${err instanceof Error ? err.message : String(err)}`,
    };
  }

  if (!isPlainObject(parsed)) {
    return {
      path: filePath,
      loaded: false,
      data: null,
      error: "Pairing file root must be a JSON object",
    };
  }

  if (parsed.schema_version !== 1) {
    return {
      path: filePath,
      loaded: false,
      data: null,
      error: `Unsupported pairing schema_version: ${String(parsed.schema_version)}`,
    };
  }

  const baseDir = path.dirname(filePath);
  const dboxUrl =
    typeof parsed.dboxUrl === "string" && isValidHttpUrl(parsed.dboxUrl)
      ? parsed.dboxUrl.trim()
      : null;
  const webConsoleUrl =
    typeof parsed.webConsoleUrl === "string" && isValidHttpUrl(parsed.webConsoleUrl)
      ? parsed.webConsoleUrl.trim()
      : null;
  const rawAdminKey =
    typeof parsed.adminKey === "string" && parsed.adminKey.trim().length > 0
      ? parsed.adminKey.trim()
      : typeof parsed.adminToken === "string"
        ? parsed.adminToken.trim()
        : "";
  const adminKey =
    rawAdminKey.length > 0 && isValidTokenSecretFormat(rawAdminKey) ? rawAdminKey : null;
  const runtimeManifestPath = readOptionalAbsolutePath(parsed.runtimeManifestPath, baseDir);
  const wrapperPath = readOptionalAbsolutePath(parsed.wrapperPath, baseDir);

  return {
    path: filePath,
    loaded: true,
    data: {
      schemaVersion: 1,
      dboxUrl,
      webConsoleUrl,
      adminKey,
      adminToken: adminKey,
      runtimeManifestPath,
      wrapperPath,
    },
    error: null,
  };
}

export function readRuntimeManifestFile(manifestPath: string): RuntimeManifestReadResult {
  const resolvedPath = path.resolve(manifestPath);
  let rawText: string;
  try {
    const stat = fs.statSync(resolvedPath);
    if (!stat.isFile()) {
      return {
        path: resolvedPath,
        loaded: false,
        data: null,
        error: `Runtime manifest is not a regular file: ${resolvedPath}`,
      };
    }
    rawText = fs.readFileSync(resolvedPath, "utf8");
  } catch (err) {
    const code = (err as NodeJS.ErrnoException | null)?.code;
    if (code === "ENOENT") {
      return { path: resolvedPath, loaded: false, data: null, error: null };
    }
    return {
      path: resolvedPath,
      loaded: false,
      data: null,
      error: `Failed to read runtime manifest: ${err instanceof Error ? err.message : String(err)}`,
    };
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(rawText);
  } catch (err) {
    return {
      path: resolvedPath,
      loaded: false,
      data: null,
      error: `Invalid JSON in runtime manifest: ${err instanceof Error ? err.message : String(err)}`,
    };
  }

  if (!isPlainObject(parsed) || parsed.schema_version !== 1) {
    return {
      path: resolvedPath,
      loaded: false,
      data: null,
      error: `Unsupported runtime-manifest schema_version at ${resolvedPath}`,
    };
  }

  const manifestDir = path.dirname(resolvedPath);
  const providerTemplateMap: Record<string, string> = {};
  if (isPlainObject(parsed.provider_template_map)) {
    for (const [k, v] of Object.entries(parsed.provider_template_map)) {
      if (typeof v === "string" && v.trim().length > 0) {
        providerTemplateMap[k] = v.trim();
      }
    }
  }

  return {
    path: resolvedPath,
    loaded: true,
    data: {
      schemaVersion: 1,
      version: typeof parsed.version === "string" ? parsed.version.trim() || null : null,
      os: typeof parsed.os === "string" ? parsed.os.trim() || null : null,
      arch: typeof parsed.arch === "string" ? parsed.arch.trim() || null : null,
      strandsBoxBin: readOptionalAbsolutePath(parsed.strands_box_bin, manifestDir),
      paseoWrapper: readOptionalAbsolutePath(parsed.paseo_wrapper, manifestDir),
      configDir: readOptionalAbsolutePath(parsed.config_dir, manifestDir),
      providerTemplateMap,
    },
    error: null,
  };
}

export function discoverRuntimeManifest(
  options: DiscoveryOptions & {
    readonly pairingData?: PaseoPairingData | null;
    readonly wrapperPath?: string;
  } = {},
): RuntimeManifestReadResult | null {
  const candidates: string[] = [];
  const env = options.env ?? process.env;

  const envManifest = env.GRIMSEL_BOX_RUNTIME_MANIFEST?.trim();
  if (envManifest && envManifest.length > 0) {
    candidates.push(path.resolve(envManifest));
  }
  if (options.runtimeManifestPath && options.runtimeManifestPath.trim().length > 0) {
    candidates.push(path.resolve(options.runtimeManifestPath.trim()));
  }
  if (options.pairingData?.runtimeManifestPath) {
    candidates.push(path.resolve(options.pairingData.runtimeManifestPath));
  }
  if (options.wrapperPath && path.isAbsolute(options.wrapperPath.trim())) {
    candidates.push(path.resolve(path.dirname(options.wrapperPath.trim()), "..", "runtime-manifest.json"));
  }
  const defaultManifest = resolveDefaultRuntimeManifestPath({
    env: options.env,
    runtimeManifestPath: options.runtimeManifestPath,
  });
  if (defaultManifest) {
    candidates.push(defaultManifest);
  }

  const seen = new Set<string>();
  for (const candidate of candidates) {
    if (seen.has(candidate)) {
      continue;
    }
    seen.add(candidate);
    const res = readRuntimeManifestFile(candidate);
    if (res.loaded) {
      return res;
    }
  }
  return null;
}

export function isExecutableFile(filePath: string): boolean {
  try {
    const stat = fs.statSync(filePath);
    if (!stat.isFile()) {
      return false;
    }
    fs.accessSync(filePath, fs.constants.X_OK);
    return true;
  } catch {
    return false;
  }
}

export function resolveExecutableOnPath(
  command: string,
  env: NodeJS.ProcessEnv = process.env,
): string | null {
  const trimmed = command.trim();
  if (trimmed.length === 0) {
    return null;
  }
  if (path.isAbsolute(trimmed) || trimmed.includes(path.sep) || trimmed.includes("/")) {
    const resolved = path.resolve(trimmed);
    return isExecutableFile(resolved) ? resolved : null;
  }
  const rawPath = env.PATH ?? "";
  if (rawPath.length === 0) {
    return null;
  }
  for (const dir of rawPath.split(path.delimiter)) {
    if (!dir) {
      continue;
    }
    const candidate = path.join(dir, trimmed);
    if (isExecutableFile(candidate)) {
      return candidate;
    }
  }
  return null;
}

export interface WrapperPathCheck {
  readonly path: string;
  readonly isAbsolute: boolean;
  readonly exists: boolean;
  readonly executable: boolean;
  readonly error: string | null;
}

export function inspectWrapperPath(rawWrapperPath: string): WrapperPathCheck {
  const trimmed = rawWrapperPath.trim();
  if (trimmed.length === 0) {
    return {
      path: "",
      isAbsolute: false,
      exists: false,
      executable: false,
      error: "wrapperPath is not configured",
    };
  }
  if (!path.isAbsolute(trimmed)) {
    return {
      path: trimmed,
      isAbsolute: false,
      exists: false,
      executable: false,
      error: `wrapperPath must be an absolute path: ${trimmed}`,
    };
  }

  try {
    const stat = fs.statSync(trimmed);
    if (!stat.isFile()) {
      return {
        path: trimmed,
        isAbsolute: true,
        exists: false,
        executable: false,
        error: `wrapperPath is not a regular file: ${trimmed}`,
      };
    }
  } catch (err) {
    const code = (err as NodeJS.ErrnoException | null)?.code;
    return {
      path: trimmed,
      isAbsolute: true,
      exists: false,
      executable: false,
      error:
        code === "ENOENT"
          ? `wrapperPath does not exist: ${trimmed}`
          : `wrapperPath cannot be accessed (${code ?? "error"}): ${trimmed}`,
    };
  }

  try {
    fs.accessSync(trimmed, fs.constants.X_OK);
    return {
      path: trimmed,
      isAbsolute: true,
      exists: true,
      executable: true,
      error: null,
    };
  } catch {
    return {
      path: trimmed,
      isAbsolute: true,
      exists: true,
      executable: false,
      error: `wrapperPath is not executable (chmod +x required): ${trimmed}`,
    };
  }
}

export interface BoxBinaryCheck {
  readonly path: string | null;
  readonly executable: boolean;
  readonly error: string | null;
}

export function resolveBoxBinaryPath(options: {
  readonly env?: NodeJS.ProcessEnv;
  readonly runtimeManifest?: RuntimeManifestData | null;
  readonly wrapperPath?: string;
  readonly systemFallbackPaths?: readonly string[];
} = {}): BoxBinaryCheck {
  const env = options.env ?? process.env;
  const envBin = env.GRIMSEL_BOX_BIN?.trim();
  if (envBin && envBin.length > 0) {
    const resolved = path.resolve(envBin);
    if (isExecutableFile(resolved)) {
      return { path: resolved, executable: true, error: null };
    }
    return {
      path: resolved,
      executable: false,
      error: `GRIMSEL_BOX_BIN is not executable: ${resolved}`,
    };
  }

  if (options.runtimeManifest?.strandsBoxBin) {
    if (isExecutableFile(options.runtimeManifest.strandsBoxBin)) {
      return { path: options.runtimeManifest.strandsBoxBin, executable: true, error: null };
    }
  }

  const fromPath = resolveExecutableOnPath("strands-box", env);
  if (fromPath) {
    return { path: fromPath, executable: true, error: null };
  }

  const defaultSystemPaths =
    options.systemFallbackPaths ??
    (!options.env || options.env === process.env
      ? ["/usr/local/lib/grimsel-box/strands-box"]
      : []);
  for (const candidate of defaultSystemPaths) {
    if (isExecutableFile(candidate)) {
      return { path: candidate, executable: true, error: null };
    }
  }

  if (options.wrapperPath && path.isAbsolute(options.wrapperPath.trim())) {
    const wrapperDir = path.dirname(options.wrapperPath.trim());
    const repoRoot = path.resolve(wrapperDir, "..", "..", "..");
    for (const rel of [
      path.join("target", "release", "strands-box"),
      path.join("target", "debug", "strands-box"),
    ]) {
      const candidate = path.join(repoRoot, rel);
      if (isExecutableFile(candidate)) {
        return { path: candidate, executable: true, error: null };
      }
    }
  }

  return {
    path: options.runtimeManifest?.strandsBoxBin ?? null,
    executable: false,
    error: "strands-box binary not found (checked GRIMSEL_BOX_BIN, runtime-manifest.json, PATH, /usr/local/lib/grimsel-box/strands-box)",
  };
}
