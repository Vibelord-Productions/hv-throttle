#!/usr/bin/env node

import { createHash, randomUUID } from "node:crypto";
import { createReadStream, createWriteStream, readFileSync, realpathSync } from "node:fs";
import {
  chmod,
  copyFile,
  lstat,
  mkdir,
  mkdtemp,
  readFile,
  readdir,
  rename,
  rm,
  stat,
  unlink,
  writeFile,
} from "node:fs/promises";
import { homedir, tmpdir } from "node:os";
import { basename, dirname, isAbsolute, join, resolve } from "node:path";
import { pipeline } from "node:stream/promises";
import { Transform } from "node:stream";
import { fileURLToPath, pathToFileURL } from "node:url";
import { spawnSync } from "node:child_process";
import { createInterface } from "node:readline/promises";

const PACKAGE_METADATA = JSON.parse(
  readFileSync(new URL("../package.json", import.meta.url), "utf8"),
);
export const INSTALLER_VERSION = PACKAGE_METADATA.version;
export const INSTALLER_PACKAGE = PACKAGE_METADATA.name;
export const DEFAULT_REPO = "bwllaming/bw-tools";
// Cleanup-only identities retained until every installer-managed legacy
// client entry has crossed one update/uninstall window.
export const LEGACY_AUTO_SWARM_MARKETPLACE = "throttle";
export const LEGACY_AUTO_SWARM_PLUGIN = `auto-swarm@${LEGACY_AUTO_SWARM_MARKETPLACE}`;
export const SHANNON_PACKAGE_SPEC = "@keygraph/shannon@1.9.0";
export const SHANNON_MARKETPLACE = "throttle-shannon";
export const SHANNON_PLUGIN = `shannon@${SHANNON_MARKETPLACE}`;

const SHANNON_ASSET_ROOT = fileURLToPath(
  new URL("../assets/shannon-codex-marketplace", import.meta.url),
);
const CORE_SKILLS_ASSET_ROOT = fileURLToPath(
  new URL("../assets/core-skills", import.meta.url),
);
const BUNDLED_BINARY_ROOT = fileURLToPath(new URL("../assets/bin", import.meta.url));
const MANAGED_MARKER = ".throttle-managed";
const MANAGED_MARKER_PREFIX = "throttle:auto-swarm:";
const LEGACY_MANAGED_MARKER = ".vibe-shunt-managed";
const LEGACY_MANAGED_MARKER_PREFIX = "vibe-shunt:auto-swarm:";
const SHANNON_MANAGED_MARKER_PREFIX = "throttle:shannon:";
const CORE_SKILL_MANAGED_MARKER_PREFIX = "throttle:core-skill:";
const CORE_SKILL_NAMES = Object.freeze([
  "throttle-workspace-tools",
  "throttle-governance",
  "throttle-capacity",
  "throttle-verification",
]);

const REPO_PATTERN = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/;
const TAG_PATTERN = /^v?\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$/;
const MAX_ARCHIVE_BYTES = 256 * 1024 * 1024;
const MAX_CHECKSUM_BYTES = 1024 * 1024;

export function usage() {
  return `${INSTALLER_PACKAGE} ${INSTALLER_VERSION}

Interactive, checksum-verified installer for Throttle.

Usage:
  npx ${INSTALLER_PACKAGE} [options]

Options:
  -y, --yes                  Accept recommended defaults without prompting
      --repo <owner/repo>    Fallback GitHub repository (default: ${DEFAULT_REPO})
      --version <tag>        Bundled or fallback Throttle version (default: latest)
      --install-dir <path>   Binary destination (default: ~/.local/bin)
      --setup                Run first-time setup after installation
      --no-setup             Skip first-time setup
      --mode <mode>          Setup mode: website (recommended) or local
      --website-url <url>    Website3 base URL (default: https://beyondwork.ai)
      --install-clients      Install managed Claude and Codex client entries
      --no-install-clients   Do not install managed client entries
      --shannon              Install Shannon and its managed Claude/Codex skills
      --no-shannon           Do not install the Shannon security-testing tool
      --uninstall-auto-swarm Remove only throttle-managed Codex/Claude Auto Swarm entries
      --uninstall-shannon    Remove only throttle-managed Shannon runtime and client entries
      --update-only          Transactionally update the machine-wide binary and managed clients
      --service              Install and start the login service
      --no-service           Do not install a login service
      --start                Start Throttle once when not installing a service
      --no-start             Do not start Throttle
      --force                Replace an existing throttle binary
      --dry-run              Print the installation plan without changing files
  -h, --help                 Show this help

Environment:
  THROTTLE_INSTALL_REPO      Default GitHub repository
  THROTTLE_INSTALL_DIR       Default binary destination
  THROTTLE_WEBSITE_URL       Default Website3 base URL
  GITHUB_TOKEN               Token used only by source-tree fallback installs
`;
}

export function envValue(env, canonical) {
  return env[canonical] || undefined;
}

function takeValue(argv, index, flag) {
  const value = argv[index + 1];
  if (!value || value.startsWith("--")) {
    throw new Error(`${flag} requires a value`);
  }
  return value;
}

export function parseArgs(argv, env = process.env) {
  const options = {
    repo: envValue(env, "THROTTLE_INSTALL_REPO") || DEFAULT_REPO,
    version: "latest",
    installDir: envValue(env, "THROTTLE_INSTALL_DIR") || join(homedir(), ".local", "bin"),
    setup: undefined,
    mode: undefined,
    websiteUrl: envValue(env, "THROTTLE_WEBSITE_URL") || "https://beyondwork.ai",
    installClients: undefined,
    shannon: undefined,
    uninstallAutoSwarm: false,
    uninstallShannon: false,
    updateOnly: false,
    service: undefined,
    start: undefined,
    force: false,
    dryRun: false,
    yes: false,
    help: false,
    provided: new Set(),
  };

  for (let index = 0; index < argv.length; index += 1) {
    const argument = argv[index];
    const [flag, inlineValue] = argument.startsWith("--")
      ? argument.split(/=(.*)/s, 2)
      : [argument, undefined];
    const value = () => {
      if (inlineValue !== undefined) return inlineValue;
      const next = takeValue(argv, index, flag);
      index += 1;
      return next;
    };

    switch (flag) {
      case "-y":
      case "--yes":
        options.yes = true;
        break;
      case "-h":
      case "--help":
        options.help = true;
        break;
      case "--repo":
        options.repo = value();
        options.provided.add("repo");
        break;
      case "--version":
        options.version = value();
        options.provided.add("version");
        break;
      case "--install-dir":
        options.installDir = value();
        options.provided.add("installDir");
        break;
      case "--setup":
        options.setup = true;
        options.provided.add("setup");
        break;
      case "--no-setup":
        options.setup = false;
        options.provided.add("setup");
        break;
      case "--mode":
        options.mode = value();
        options.provided.add("mode");
        break;
      case "--website-url":
        options.websiteUrl = value();
        options.provided.add("websiteUrl");
        break;
      case "--install-clients":
        options.installClients = true;
        options.provided.add("installClients");
        break;
      case "--no-install-clients":
        options.installClients = false;
        options.provided.add("installClients");
        break;
      case "--shannon":
        options.shannon = true;
        options.provided.add("shannon");
        break;
      case "--no-shannon":
        options.shannon = false;
        options.provided.add("shannon");
        break;
      case "--uninstall-auto-swarm":
        options.uninstallAutoSwarm = true;
        break;
      case "--uninstall-shannon":
        options.uninstallShannon = true;
        break;
      case "--update-only":
        options.updateOnly = true;
        break;
      case "--service":
        options.service = true;
        options.provided.add("service");
        break;
      case "--no-service":
        options.service = false;
        options.provided.add("service");
        break;
      case "--start":
        options.start = true;
        options.provided.add("start");
        break;
      case "--no-start":
        options.start = false;
        options.provided.add("start");
        break;
      case "--force":
        options.force = true;
        break;
      case "--dry-run":
        options.dryRun = true;
        break;
      default:
        throw new Error(`unknown option: ${argument}`);
    }
  }

  return options;
}

export function targetFor(platform = process.platform, architecture = process.arch) {
  const targets = new Map([
    ["darwin:arm64", "aarch64-apple-darwin"],
    ["linux:x64", "x86_64-unknown-linux-gnu"],
    ["linux:arm64", "aarch64-unknown-linux-gnu"],
  ]);
  const target = targets.get(`${platform}:${architecture}`);
  if (!target) {
    const detail = platform === "darwin" && architecture === "x64"
      ? "macOS Intel release assets are not currently produced"
      : "only macOS arm64 and Linux x64/arm64 are currently supported";
    throw new Error(`unsupported platform ${platform}/${architecture}: ${detail}`);
  }
  return target;
}

export function validateOptions(options) {
  if (!REPO_PATTERN.test(options.repo)) {
    throw new Error(`invalid GitHub repository "${options.repo}"; expected owner/repo`);
  }
  if (options.version !== "latest" && !TAG_PATTERN.test(options.version)) {
    throw new Error(`invalid release version "${options.version}"; expected latest or vX.Y.Z`);
  }
  if (!options.installDir.trim()) {
    throw new Error("install directory cannot be empty");
  }
  if (dirname(resolve(options.installDir)) === resolve(options.installDir)) {
    throw new Error("install directory cannot be a filesystem root");
  }
  if (options.updateOnly) {
    const updateConflicts = new Map([
      ["setup", "setup"],
      ["mode", "mode"],
      ["websiteUrl", "website-url"],
      ["installClients", "install-clients"],
      ["shannon", "shannon"],
    ]);
    const conflict = [...updateConflicts.keys()].find((flag) => options.provided.has(flag));
    if (conflict) {
      throw new Error(`--update-only cannot be combined with --${updateConflicts.get(conflict)}`);
    }
  }
  if (options.setup === false && options.installClients === true) {
    throw new Error("--install-clients requires --setup");
  }
  if (options.shannon === true && (options.setup !== true || options.installClients !== true)) {
    throw new Error("--shannon requires --setup and --install-clients");
  }
  if (!new Set(["website", "local"]).has(options.mode)) {
    throw new Error(`invalid setup mode "${options.mode}"; expected website or local`);
  }
  try {
    const websiteUrl = new URL(options.websiteUrl);
    if (!new Set(["http:", "https:"]).has(websiteUrl.protocol)) throw new Error();
    const loopback = new Set(["localhost", "127.0.0.1", "[::1]", "::1"]);
    if (websiteUrl.protocol === "http:" && !loopback.has(websiteUrl.hostname)) {
      throw new Error();
    }
  } catch {
    throw new Error(`invalid Website3 URL "${options.websiteUrl}"; use HTTPS except for loopback development`);
  }
  if (options.service === true && options.start === true) {
    throw new Error("--service and --start are mutually exclusive; the service starts Throttle");
  }
  return options;
}

export function validateUninstallOptions(options) {
  const conflictingFlags = [
    "repo",
    "version",
    "installDir",
    "setup",
    "mode",
    "websiteUrl",
    "installClients",
    "shannon",
    "service",
    "start",
  ];
  const conflict = conflictingFlags.find((flag) => options.provided.has(flag));
  if (conflict || options.force || options.updateOnly) {
    throw new Error("managed-tool uninstall is mutually exclusive with installation and setup options");
  }
}

export function applyRecommendedDefaults(options) {
  const service = options.service ?? true;
  if (options.updateOnly) {
    return {
      ...options,
      installDir: resolve(options.installDir.replace(/^~(?=$|\/)/, homedir())),
      setup: false,
      mode: "website",
      installClients: false,
      shannon: false,
      service,
      start: options.start ?? !service,
      force: true,
    };
  }
  const setup = options.setup ?? true;
  const installClients = options.installClients ?? setup;
  return {
    ...options,
    installDir: resolve(options.installDir.replace(/^~(?=$|\/)/, homedir())),
    setup,
    mode: options.mode ?? "website",
    installClients,
    // Shannon executes active exploits and downloads an AGPL tool plus a
    // Docker worker image, so it remains an explicit opt-in even under --yes.
    shannon: options.shannon ?? false,
    service,
    start: options.start ?? !service,
  };
}

async function askText(reader, question, current) {
  const answer = (await reader.question(`${question} [${current}]: `)).trim();
  return answer || current;
}

async function askBoolean(reader, question, recommended = true) {
  const marker = recommended ? "Y/n" : "y/N";
  while (true) {
    const answer = (await reader.question(`${question} [${marker}]: `)).trim().toLowerCase();
    if (!answer) return recommended;
    if (["y", "yes"].includes(answer)) return true;
    if (["n", "no"].includes(answer)) return false;
    process.stdout.write("Please answer yes or no.\n");
  }
}

export async function collectInteractiveOptions(options, input = process.stdin, output = process.stdout) {
  if (options.updateOnly) return applyRecommendedDefaults(options);
  const interactive = !options.yes && input.isTTY && output.isTTY;
  if (!interactive) return applyRecommendedDefaults(options);

  const reader = createInterface({ input, output });
  try {
    output.write("\nConfigure your Throttle installation\n\n");
    if (!options.provided.has("repo")) {
      options.repo = await askText(reader, "GitHub release repository", options.repo);
    }
    if (!options.provided.has("version")) {
      options.version = await askText(reader, "Release tag", options.version);
    }
    if (!options.provided.has("installDir")) {
      options.installDir = await askText(reader, "Install directory", options.installDir);
    }
    if (options.setup === undefined) {
      options.setup = await askBoolean(reader, "Run Throttle setup after installing?", true);
    }
    if (options.setup && options.mode === undefined) {
      const useWebsite = await askBoolean(
        reader,
        "Use Website3 sign-in and your user-scoped vault? (choose no for local-only setup)",
        true,
      );
      options.mode = useWebsite ? "website" : "local";
    }
    if (options.setup && options.installClients === undefined) {
      options.installClients = await askBoolean(
        reader,
        "Install managed Claude and Codex client entries?",
        true,
      );
    }
    if (options.setup && options.installClients && options.shannon === undefined) {
      options.shannon = await askBoolean(
        reader,
        "Install Shannon for authorized, non-production security testing?",
        false,
      );
    }
    if (!options.setup && options.installClients === undefined) options.installClients = false;
    if ((!options.setup || !options.installClients) && options.shannon === undefined) {
      options.shannon = false;
    }
    if (options.service === undefined) {
      options.service = await askBoolean(reader, "Install and start Throttle as a login service?", true);
    }
    if (options.service) {
      options.start = false;
    } else if (options.start === undefined) {
      options.start = await askBoolean(reader, "Start Throttle once after installing?", true);
    }

    const planned = applyRecommendedDefaults(options);
    validateOptions(planned);
    const destination = join(planned.installDir, "throttle");
    if (!planned.dryRun && !planned.force && await pathExists(destination)) {
      planned.force = await askBoolean(reader, `Replace existing ${destination}?`, false);
      if (!planned.force) throw new Error("installation cancelled");
    }
    printPlan(planned, targetFor(), output);
    if (!(await askBoolean(reader, "Continue with this installation?", true))) {
      throw new Error("installation cancelled");
    }
    return planned;
  } finally {
    reader.close();
  }
}

export function parseChecksums(contents) {
  const entries = new Map();
  for (const line of contents.split(/\r?\n/)) {
    const match = line.trim().match(/^([a-fA-F0-9]{64})\s+[* ]?(.+)$/);
    if (match) entries.set(match[2], match[1].toLowerCase());
  }
  return entries;
}

export async function sha256File(path) {
  const hash = createHash("sha256");
  for await (const chunk of createReadStream(path)) hash.update(chunk);
  return hash.digest("hex");
}

export async function verifyChecksum(archivePath, checksumsPath, assetName) {
  const checksums = parseChecksums(await readFile(checksumsPath, "utf8"));
  const expected = checksums.get(assetName);
  if (!expected) throw new Error(`checksums.txt has no entry for ${assetName}`);
  const actual = await sha256File(archivePath);
  if (actual !== expected) {
    throw new Error(`checksum mismatch for ${assetName}: expected ${expected}, received ${actual}`);
  }
  return actual;
}

export async function bundledBinaryFor(
  target,
  root = BUNDLED_BINARY_ROOT,
) {
  const targetRoot = join(root, target);
  const source = join(targetRoot, "throttle");
  const checksumsPath = join(root, "checksums.txt");
  const [rootMetadata, targetMetadata, sourceMetadata, checksumMetadata] = await Promise.all([
    lstat(root).catch((error) => error.code === "ENOENT" ? undefined : Promise.reject(error)),
    lstat(targetRoot).catch((error) => error.code === "ENOENT" ? undefined : Promise.reject(error)),
    lstat(source).catch((error) => error.code === "ENOENT" ? undefined : Promise.reject(error)),
    lstat(checksumsPath).catch((error) => error.code === "ENOENT" ? undefined : Promise.reject(error)),
  ]);
  if (!rootMetadata && !targetMetadata && !sourceMetadata && !checksumMetadata) return undefined;
  if (!rootMetadata || !targetMetadata || !sourceMetadata || !checksumMetadata) {
    throw new Error(`private npm package has an incomplete ${target} binary bundle`);
  }
  if (!rootMetadata.isDirectory() || rootMetadata.isSymbolicLink() ||
      !targetMetadata.isDirectory() || targetMetadata.isSymbolicLink() ||
      !sourceMetadata.isFile() || sourceMetadata.isSymbolicLink() ||
      !checksumMetadata.isFile() || checksumMetadata.isSymbolicLink()) {
    throw new Error(`private npm package has an unsafe ${target} binary bundle`);
  }
  if (sourceMetadata.size < 1 || sourceMetadata.size > MAX_ARCHIVE_BYTES) {
    throw new Error(`private npm package has an invalid ${target} binary size`);
  }
  if (checksumMetadata.size < 1 || checksumMetadata.size > MAX_CHECKSUM_BYTES) {
    throw new Error("private npm package has an invalid checksum manifest size");
  }
  const assetName = `${target}/throttle`;
  const checksum = await verifyChecksum(source, checksumsPath, assetName);
  return { source, checksum };
}

function githubHeaders() {
  const headers = {
    Accept: "application/vnd.github+json",
    "User-Agent": `throttle/${INSTALLER_VERSION}`,
    "X-GitHub-Api-Version": "2022-11-28",
  };
  if (process.env.GITHUB_TOKEN) headers.Authorization = `Bearer ${process.env.GITHUB_TOKEN}`;
  return headers;
}

async function resolveRelease(repo, version) {
  const endpoint = version === "latest"
    ? `https://api.github.com/repos/${repo}/releases/latest`
    : `https://api.github.com/repos/${repo}/releases/tags/${encodeURIComponent(normalizeTag(version))}`;
  const response = await fetch(endpoint, { headers: githubHeaders(), redirect: "follow" });
  if (!response.ok) {
    throw new Error(`GitHub release lookup failed (${response.status}) for ${repo} ${version}`);
  }
  const release = await response.json();
  if (!release.tag_name || !Array.isArray(release.assets)) {
    throw new Error("GitHub returned an invalid release response");
  }
  if (!TAG_PATTERN.test(release.tag_name)) {
    throw new Error(`GitHub returned an unsafe release tag "${release.tag_name}"`);
  }
  return release;
}

function normalizeTag(version) {
  return version.startsWith("v") ? version : `v${version}`;
}

function releaseAsset(release, name) {
  const asset = release.assets.find((candidate) => candidate.name === name);
  if (!asset?.browser_download_url) {
    throw new Error(`release ${release.tag_name} does not contain ${name}`);
  }
  return asset.browser_download_url;
}

async function download(url, destination, maxBytes) {
  const response = await fetch(url, { headers: githubHeaders(), redirect: "follow" });
  if (!response.ok || !response.body) {
    throw new Error(`download failed (${response.status}) for ${basename(destination)}`);
  }
  const declared = Number(response.headers.get("content-length"));
  if (Number.isFinite(declared) && declared > maxBytes) {
    throw new Error(`download exceeds ${maxBytes} byte limit for ${basename(destination)}`);
  }
  let received = 0;
  const limiter = new Transform({
    transform(chunk, _encoding, callback) {
      received += chunk.length;
      if (received > maxBytes) {
        callback(new Error(`download exceeds ${maxBytes} byte limit for ${basename(destination)}`));
      } else {
        callback(null, chunk);
      }
    },
  });
  await pipeline(response.body, limiter, createWriteStream(destination, { mode: 0o600 }));
}

const RUN_CHILD_STARTED = Symbol("run-child-started");

function commandError(error, childStarted) {
  Object.defineProperty(error, RUN_CHILD_STARTED, { value: childStarted });
  return error;
}

function run(command, args, options = {}) {
  let result;
  try {
    result = spawnSync(command, args, { stdio: "inherit", ...options });
  } catch (error) {
    throw commandError(error, false);
  }
  if (result.error) throw commandError(result.error, false);
  if (result.status !== 0) {
    throw commandError(
      new Error(`${basename(command)} ${args.join(" ")} exited with status ${result.status}`),
      true,
    );
  }
}

function capture(command, args) {
  const result = spawnSync(command, args, {
    encoding: "utf8",
    maxBuffer: 1024 * 1024,
    stdio: ["ignore", "pipe", "pipe"],
  });
  if (result.error) throw result.error;
  if (result.status !== 0) {
    throw new Error(`${basename(command)} ${args[0]} rejected the release archive`);
  }
  return result.stdout;
}

export function validateArchiveListing(namesText, verboseText, bundleRoot) {
  const names = namesText.split(/\r?\n/).filter(Boolean);
  const verbose = verboseText.split(/\r?\n/).filter(Boolean);
  const expectedDirectory = `${bundleRoot}/`;
  const expectedBinary = `${bundleRoot}/throttle`;
  const allowed = new Set([
    expectedDirectory,
    expectedBinary,
    `${bundleRoot}/README.md`,
    `${bundleRoot}/LICENSE`,
  ]);
  if (names.length === 0 || names.length > allowed.size || new Set(names).size !== names.length) {
    throw new Error("release archive contains an invalid or duplicate entry set");
  }
  for (const name of names) {
    if (!allowed.has(name)) {
      throw new Error(`release archive contains unexpected entry: ${name}`);
    }
  }
  if (!names.includes(expectedBinary) || verbose.length !== names.length) {
    throw new Error("release archive does not contain the expected Throttle binary");
  }
  names.forEach((name, index) => {
    const type = verbose[index]?.[0];
    const expectedType = name === expectedDirectory ? "d" : "-";
    if (type !== expectedType) {
      throw new Error(`release archive entry has unsafe type: ${name}`);
    }
  });
}

function validateReleaseArchive(archivePath, bundleRoot) {
  const names = capture("tar", ["-tzf", archivePath]);
  const verbose = capture("tar", ["-tvzf", archivePath]);
  validateArchiveListing(names, verbose, bundleRoot);
}

async function pathExists(path) {
  try {
    await stat(path);
    return true;
  } catch (error) {
    if (error.code === "ENOENT") return false;
    throw error;
  }
}

async function installBinary(source, destination) {
  await mkdir(dirname(destination), { recursive: true });
  const temporary = join(dirname(destination), `.throttle-${process.pid}-${Date.now()}`);
  try {
    await copyFile(source, temporary);
    await chmod(temporary, 0o755);
    await rename(temporary, destination);
  } finally {
    await unlink(temporary).catch((error) => {
      if (error.code !== "ENOENT") throw error;
    });
  }
}

// The throttle-install.json sidecar records which npm package installed the
// binary. It is copied as a pair with the binary and always sits ADJACENT to it,
// so the Rust loader
// (provenance::install_identity) finds it beside the executable in every shape.
async function installSidecar(source, destination) {
  await mkdir(dirname(destination), { recursive: true });
  const temporary = join(dirname(destination), `.throttle-install-${process.pid}-${Date.now()}.json`);
  try {
    await copyFile(source, temporary);
    await chmod(temporary, 0o644);
    await rename(temporary, destination);
  } finally {
    await unlink(temporary).catch((error) => {
      if (error.code !== "ENOENT") throw error;
    });
  }
}

function checkedBasePath(value, label) {
  if (!isAbsolute(value)) {
    throw new Error(`${label} must be an absolute path`);
  }
  const normalized = resolve(value);
  if (dirname(normalized) === normalized) {
    throw new Error(`${label} cannot be a filesystem root`);
  }
  return normalized;
}

const UPDATE_LOCK_STALE_MS = 60 * 60 * 1000;

async function updateLockOwnerIsRunning(ownerPath) {
  const owner = await readFile(ownerPath, "utf8")
    .then((contents) => JSON.parse(contents))
    .catch(() => undefined);
  if (!Number.isSafeInteger(owner?.pid) || owner.pid <= 0) return false;
  try {
    process.kill(owner.pid, 0);
    return true;
  } catch (error) {
    if (error.code === "ESRCH") return false;
    if (error.code === "EPERM") return true;
    throw error;
  }
}

/**
 * Acquire the per-user updater lock. The directory creation is atomic, while
 * the random ownership token prevents a stale process from removing a lock
 * that a newer updater has already taken over.
 */
export async function acquireUpdateLock({
  home = homedir(),
  env = process.env,
  now = Date.now(),
  staleMs = UPDATE_LOCK_STALE_MS,
} = {}) {
  const safeHome = checkedBasePath(resolve(home), "home directory");
  const stateHome = checkedBasePath(
    env.XDG_STATE_HOME || join(safeHome, ".local", "state"),
    "XDG_STATE_HOME",
  );
  const lockPath = join(stateHome, "throttle", "autoupdate.lock");
  const ownerPath = join(lockPath, "owner.json");
  const token = randomUUID();
  await mkdir(dirname(lockPath), { recursive: true, mode: 0o700 });

  for (let attempt = 0; attempt < 3; attempt += 1) {
    try {
      await mkdir(lockPath, { mode: 0o700 });
      try {
        await writeFile(
          ownerPath,
          `${JSON.stringify({ token, pid: process.pid, startedAt: new Date(now).toISOString() })}\n`,
          { mode: 0o600 },
        );
      } catch (error) {
        await rm(lockPath, { recursive: true, force: true });
        throw error;
      }
      return {
        path: lockPath,
        async release() {
          const owner = await readFile(ownerPath, "utf8")
            .then((contents) => JSON.parse(contents))
            .catch(() => undefined);
          if (owner?.token === token) {
            await rm(lockPath, { recursive: true, force: true });
          }
        },
      };
    } catch (error) {
      if (error.code !== "EEXIST") throw error;
      const metadata = await lstat(lockPath).catch((statError) => {
        if (statError.code === "ENOENT") return undefined;
        throw statError;
      });
      if (!metadata) continue;
      if (!metadata.isDirectory() || metadata.isSymbolicLink()) {
        throw new Error(`refusing unsafe updater lock path: ${lockPath}`);
      }
      if (now - metadata.mtimeMs <= staleMs) {
        throw new Error(`another Throttle update is already running (${lockPath})`);
      }
      if (await updateLockOwnerIsRunning(ownerPath)) {
        throw new Error(`another Throttle update is still running (${lockPath})`);
      }
      await rm(lockPath, { recursive: true, force: false }).catch((removeError) => {
        if (removeError.code !== "ENOENT") throw removeError;
      });
    }
  }
  throw new Error(`could not acquire Throttle updater lock: ${lockPath}`);
}

export function autoSwarmInstallPaths({ home = homedir(), env = process.env } = {}) {
  const safeHome = checkedBasePath(resolve(home), "home directory");
  const dataHome = checkedBasePath(
    env.XDG_DATA_HOME || join(safeHome, ".local", "share"),
    "XDG_DATA_HOME",
  );
  const codexHome = checkedBasePath(
    env.CODEX_HOME || join(safeHome, ".codex"),
    "CODEX_HOME",
  );
  const claudeHome = checkedBasePath(
    env.CLAUDE_CONFIG_DIR || join(safeHome, ".claude"),
    "CLAUDE_CONFIG_DIR",
  );
  return {
    codexHome,
    claudeHome,
    marketplaceRoot: join(dataHome, "throttle", "codex-marketplace"),
    codexSkillRoot: join(codexHome, "skills", "auto-swarm"),
    claudeSkillRoot: join(claudeHome, "skills", "auto-swarm"),
  };
}

export function shannonInstallPaths({ home = homedir(), env = process.env } = {}) {
  const safeHome = checkedBasePath(resolve(home), "home directory");
  const dataHome = checkedBasePath(
    env.XDG_DATA_HOME || join(safeHome, ".local", "share"),
    "XDG_DATA_HOME",
  );
  const codexHome = checkedBasePath(
    env.CODEX_HOME || join(safeHome, ".codex"),
    "CODEX_HOME",
  );
  const claudeHome = checkedBasePath(
    env.CLAUDE_CONFIG_DIR || join(safeHome, ".claude"),
    "CLAUDE_CONFIG_DIR",
  );
  return {
    codexHome,
    claudeHome,
    toolRoot: join(dataHome, "throttle", "tools", "shannon"),
    marketplaceRoot: join(dataHome, "throttle", "shannon-codex-marketplace"),
    codexSkillRoot: join(codexHome, "skills", "shannon"),
    claudeSkillRoot: join(claudeHome, "skills", "shannon"),
  };
}

export function coreSkillInstallPaths({ home = homedir(), env = process.env } = {}) {
  const safeHome = checkedBasePath(resolve(home), "home directory");
  const codexHome = checkedBasePath(
    env.CODEX_HOME || join(safeHome, ".codex"),
    "CODEX_HOME",
  );
  const claudeHome = checkedBasePath(
    env.CLAUDE_CONFIG_DIR || join(safeHome, ".claude"),
    "CLAUDE_CONFIG_DIR",
  );
  return CORE_SKILL_NAMES.flatMap((name) => [
    { name, client: "codex", destination: join(codexHome, "skills", name) },
    { name, client: "claude", destination: join(claudeHome, "skills", name) },
  ]);
}

async function copyTrustedTree(source, destination) {
  const metadata = await lstat(source);
  if (metadata.isSymbolicLink()) {
    throw new Error(`refusing symlink in packaged managed assets: ${source}`);
  }
  if (metadata.isDirectory()) {
    await mkdir(destination, { recursive: true, mode: 0o755 });
    await chmod(destination, metadata.mode & 0o777);
    const entries = await readdir(source, { withFileTypes: true });
    for (const entry of entries) {
      if (entry.isSymbolicLink()) {
        throw new Error(`refusing symlink in packaged managed assets: ${join(source, entry.name)}`);
      }
      await copyTrustedTree(join(source, entry.name), join(destination, entry.name));
    }
    return;
  }
  if (!metadata.isFile()) {
    throw new Error(`refusing special file in packaged managed assets: ${source}`);
  }
  await copyFile(source, destination);
  await chmod(destination, metadata.mode & 0o777);
}

export function statePathsForInstall({ home = homedir(), env = process.env } = {}) {
  const safeHome = checkedBasePath(resolve(home), "home directory");
  const configHome = checkedBasePath(
    env.XDG_CONFIG_HOME || join(safeHome, ".config"),
    "XDG_CONFIG_HOME",
  );
  const dataHome = checkedBasePath(
    env.XDG_DATA_HOME || join(safeHome, ".local", "share"),
    "XDG_DATA_HOME",
  );
  const codexHome = checkedBasePath(
    env.CODEX_HOME || join(safeHome, ".codex"),
    "CODEX_HOME",
  );
  const claudeHome = checkedBasePath(
    env.CLAUDE_CONFIG_DIR || join(safeHome, ".claude"),
    "CLAUDE_CONFIG_DIR",
  );
  const codexConfig = join(codexHome, "config.toml");
  const throttleCodexConfig = join(safeHome, ".codex", "config.toml");
  const claudeConfig = join(safeHome, ".claude.json");
  const managedClaudeSettings = process.platform === "darwin"
    ? join(safeHome, "Library", "Application Support", "Claude", "managed_settings.json")
    : join(configHome, "claude", "managed_settings.json");
  const autoSwarm = autoSwarmInstallPaths({ home: safeHome, env });
  const shannon = shannonInstallPaths({ home: safeHome, env });
  const coreSkills = coreSkillInstallPaths({ home: safeHome, env });

  // Canonical DM-CONFIG and its two migration backups are deliberately absent.
  // The installed `throttle setup` subprocess mutates them through Rust's
  // lock-owned, post-lock-reload publisher.  A generic npm snapshot has no
  // ownership lease on that file and must not erase an operator or concurrent
  // Throttle edit merely because a later installer step fails.  The remaining
  // paths are installer/client state and retain transactional rollback.
  return [...new Set([
    join(configHome, "throttle", "credentials.json"),
    join(dataHome, "throttle", "install_id"),
    join(safeHome, ".claude", "settings.json"),
    join(claudeHome, "settings.json"),
    managedClaudeSettings,
    codexConfig,
    `${codexConfig}.throttle-backup`,
    throttleCodexConfig,
    `${throttleCodexConfig}.throttle-backup`,
    claudeConfig,
    `${claudeConfig}.throttle-backup`,
    autoSwarm.marketplaceRoot,
    autoSwarm.codexSkillRoot,
    autoSwarm.claudeSkillRoot,
    shannon.toolRoot,
    shannon.marketplaceRoot,
    shannon.codexSkillRoot,
    shannon.claudeSkillRoot,
    ...coreSkills.map((skill) => skill.destination),
  ])];
}

async function snapshotInstallerState({
  home = homedir(),
  env = process.env,
  paths,
} = {}) {
  const root = await mkdtemp(join(tmpdir(), "throttle-state-"));
  const snapshots = [];
  const statePaths = paths || statePathsForInstall({ home, env });
  try {
    for (const [index, destination] of statePaths.entries()) {
      const metadata = await lstat(destination).catch((error) => {
        if (error.code === "ENOENT") return undefined;
        throw error;
      });
      if (metadata?.isSymbolicLink() || (metadata && !metadata.isFile() && !metadata.isDirectory())) {
        throw new Error(`refusing unsafe installer state path: ${destination}`);
      }
      const backup = join(root, String(index));
      if (metadata) await copyTrustedTree(destination, backup);
      snapshots.push({ destination, backup, existed: Boolean(metadata) });
    }
  } catch (error) {
    await rm(root, { recursive: true, force: true });
    throw error;
  }

  return {
    async commit() {
      await rm(root, { recursive: true, force: true });
    },
    async rollback() {
      for (const snapshot of [...snapshots].reverse()) {
        const current = await lstat(snapshot.destination).catch((error) => {
          if (error.code === "ENOENT") return undefined;
          throw error;
        });
        if (current && !current.isFile() && !current.isDirectory() && !current.isSymbolicLink()) {
          throw new Error(`refusing unsafe rollback path: ${snapshot.destination}`);
        }
        if (current) {
          await rm(snapshot.destination, {
            recursive: current.isDirectory(),
            force: false,
          });
        }
        if (snapshot.existed) {
          await mkdir(dirname(snapshot.destination), { recursive: true, mode: 0o700 });
          await copyTrustedTree(snapshot.backup, snapshot.destination);
        }
      }
      await rm(root, { recursive: true, force: true });
    },
  };
}

async function validateManagedDestination(destination, markerPrefix = MANAGED_MARKER_PREFIX) {
  let metadata;
  try {
    metadata = await lstat(destination);
  } catch (error) {
    if (error.code === "ENOENT") return false;
    throw error;
  }
  if (metadata.isSymbolicLink()) {
    throw new Error(`refusing to replace symlinked managed client destination: ${destination}`);
  }
  if (!metadata.isDirectory()) {
    throw new Error(`refusing to replace non-directory managed client destination: ${destination}`);
  }
  let markerPath = join(destination, MANAGED_MARKER);
  let expectedPrefix = markerPrefix;
  let markerMetadata;
  try {
    markerMetadata = await lstat(markerPath);
  } catch (error) {
    if (error.code !== "ENOENT") throw error;
    if (markerPrefix !== MANAGED_MARKER_PREFIX) {
      throw new Error(`refusing to replace unmanaged client destination: ${destination}`);
    }
    markerPath = join(destination, LEGACY_MANAGED_MARKER);
    expectedPrefix = LEGACY_MANAGED_MARKER_PREFIX;
    markerMetadata = await lstat(markerPath).catch((legacyError) => {
      if (legacyError.code === "ENOENT") {
        throw new Error(`refusing to replace unmanaged client destination: ${destination}`);
      }
      throw legacyError;
    });
  }
  if (!markerMetadata.isFile() || markerMetadata.size > 256) {
    throw new Error(`invalid managed client marker: ${markerPath}`);
  }
  const marker = await readFile(markerPath, "utf8");
  if (!marker.startsWith(expectedPrefix)) {
    throw new Error(`refusing to replace unmanaged client destination: ${destination}`);
  }
  return true;
}

export async function replaceManagedDirectory(
  source,
  destination,
  configure = async () => {},
  markerPrefix = MANAGED_MARKER_PREFIX,
) {
  const safeSource = checkedBasePath(resolve(source), "asset source");
  const safeDestination = checkedBasePath(resolve(destination), "managed destination");
  const existed = await validateManagedDestination(safeDestination, markerPrefix);
  const parent = dirname(safeDestination);
  await mkdir(parent, { recursive: true, mode: 0o700 });
  const temporary = await mkdtemp(join(parent, ".throttle-client-install-"));
  let backup;
  let installed = false;
  try {
    await copyTrustedTree(safeSource, temporary);
    await configure(temporary);
    await writeFile(
      join(temporary, MANAGED_MARKER),
      `${markerPrefix}${INSTALLER_VERSION}\n`,
      { mode: 0o600, flag: "wx" },
    );
    if (existed) {
      backup = join(parent, `.throttle-managed-backup-${randomUUID()}`);
      await rename(safeDestination, backup);
    }
    try {
      await rename(temporary, safeDestination);
      installed = true;
    } catch (error) {
      if (backup) await rename(backup, safeDestination);
      throw error;
    }
    if (backup) await rm(backup, { recursive: true, force: true });
  } finally {
    if (!installed) await rm(temporary, { recursive: true, force: true });
  }
}

function commandAvailable(command, env) {
  const result = spawnSync(command, ["--version"], { env, stdio: "ignore" });
  return !result.error && result.status === 0;
}

export async function installCoreSkills({
  home = homedir(),
  env = process.env,
  output = process.stdout,
} = {}) {
  const paths = coreSkillInstallPaths({ home, env });
  // Validate every destination before replacing any one of them. This keeps
  // an unmanaged Claude/Codex skill from turning a partial refresh into split
  // client guidance.
  for (const { destination } of paths) {
    await validateManagedDestination(destination, CORE_SKILL_MANAGED_MARKER_PREFIX);
  }
  for (const { name, client, destination } of paths) {
    const source = join(CORE_SKILLS_ASSET_ROOT, name);
    await replaceManagedDirectory(
      source,
      destination,
      async () => {},
      CORE_SKILL_MANAGED_MARKER_PREFIX,
    );
    output.write(`Installed ${client} $${name} skill.\n`);
  }
}

export async function uninstallAutoSwarmClients({
  home = homedir(),
  env = process.env,
  runner = run,
  codexAvailable,
  dryRun = false,
  output = process.stdout,
} = {}) {
  const paths = autoSwarmInstallPaths({ home, env });
  const managedPaths = [
    paths.marketplaceRoot,
    paths.codexSkillRoot,
    paths.claudeSkillRoot,
  ];
  const existing = [];
  // Validate every destination before changing Codex configuration or files.
  // One unmanaged/symlinked path aborts the whole operation.
  for (const destination of managedPaths) {
    if (await validateManagedDestination(destination)) existing.push(destination);
  }
  if (dryRun) {
    for (const destination of existing) output.write(`Would remove managed Auto Swarm entry ${destination}.\n`);
    if (existing.length === 0) output.write("No managed Auto Swarm entries found.\n");
    return { removed: [] };
  }

  if (existing.includes(paths.marketplaceRoot) &&
      (codexAvailable ?? commandAvailable("codex", env))) {
    // The filesystem marker proves this is our marketplace before we alter
    // Codex's registry. Removal commands are idempotent across Codex versions;
    // an already-absent registry entry must not prevent managed-file cleanup.
    try {
      runner("codex", ["plugin", "remove", LEGACY_AUTO_SWARM_PLUGIN, "--json"], { env });
    } catch {
      output.write(`Codex plugin ${LEGACY_AUTO_SWARM_PLUGIN} was already absent.\n`);
    }
    try {
      runner("codex", ["plugin", "marketplace", "remove", LEGACY_AUTO_SWARM_MARKETPLACE, "--json"], { env });
    } catch {
      output.write(`Codex marketplace ${LEGACY_AUTO_SWARM_MARKETPLACE} was already absent.\n`);
    }
  }
  for (const destination of existing) {
    await rm(destination, { recursive: true, force: false });
    output.write(`Removed managed Auto Swarm entry ${destination}.\n`);
  }
  if (existing.length === 0) output.write("No managed Auto Swarm entries found.\n");
  return { removed: existing };
}

async function installShannonRuntime(destination, { env = process.env, runner = run } = {}) {
  const safeDestination = checkedBasePath(resolve(destination), "managed Shannon runtime");
  const existed = await validateManagedDestination(
    safeDestination,
    SHANNON_MANAGED_MARKER_PREFIX,
  );
  const parent = dirname(safeDestination);
  await mkdir(parent, { recursive: true, mode: 0o700 });
  const temporary = await mkdtemp(join(parent, ".shannon-install-"));
  let backup;
  let installed = false;
  try {
    runner(
      "npm",
      [
        "install",
        "--prefix",
        temporary,
        "--omit=dev",
        "--ignore-scripts",
        "--no-audit",
        "--no-fund",
        "--save-exact",
        SHANNON_PACKAGE_SPEC,
      ],
      { env },
    );
    const packageRoot = join(temporary, "node_modules", "@keygraph", "shannon");
    const metadata = JSON.parse(await readFile(join(packageRoot, "package.json"), "utf8"));
    if (metadata.name !== "@keygraph/shannon" || metadata.version !== "1.9.0") {
      throw new Error(`unexpected Shannon package identity ${metadata.name}@${metadata.version}`);
    }
    const cli = await lstat(join(packageRoot, "dist", "index.mjs"));
    if (!cli.isFile() || cli.isSymbolicLink()) {
      throw new Error("installed Shannon CLI is not a regular file");
    }
    await writeFile(
      join(temporary, MANAGED_MARKER),
      `${SHANNON_MANAGED_MARKER_PREFIX}${INSTALLER_VERSION}\n`,
      { mode: 0o600, flag: "wx" },
    );
    if (existed) {
      backup = join(parent, `.shannon-backup-${randomUUID()}`);
      await rename(safeDestination, backup);
    }
    try {
      await rename(temporary, safeDestination);
      installed = true;
    } catch (error) {
      if (backup) await rename(backup, safeDestination);
      throw error;
    }
    if (backup) await rm(backup, { recursive: true, force: true });
  } finally {
    if (!installed) await rm(temporary, { recursive: true, force: true });
  }
}

export async function installShannonClients({
  home = homedir(),
  env = process.env,
  runner = run,
  codexAvailable,
  output = process.stdout,
} = {}) {
  const paths = shannonInstallPaths({ home, env });
  await installShannonRuntime(paths.toolRoot, { env, runner });
  output.write(`Installed ${SHANNON_PACKAGE_SPEC} in Throttle's managed tool directory.\n`);

  await replaceManagedDirectory(
    SHANNON_ASSET_ROOT,
    paths.marketplaceRoot,
    async () => {},
    SHANNON_MANAGED_MARKER_PREFIX,
  );
  const hasCodex = codexAvailable ?? commandAvailable("codex", env);
  if (hasCodex) {
    await mkdir(paths.codexHome, { recursive: true, mode: 0o700 });
    runner("codex", ["plugin", "marketplace", "add", paths.marketplaceRoot, "--json"], { env });
    runner("codex", ["plugin", "add", SHANNON_PLUGIN, "--json"], { env });
    output.write(`Installed Codex plugin ${SHANNON_PLUGIN}.\n`);
  } else {
    const skillSource = join(
      paths.marketplaceRoot,
      "plugins",
      "shannon",
      "skills",
      "shannon",
    );
    await replaceManagedDirectory(
      skillSource,
      paths.codexSkillRoot,
      async () => {},
      SHANNON_MANAGED_MARKER_PREFIX,
    );
    output.write("Codex CLI was not found; installed the Shannon skill directly.\n");
  }

  const claudeSkillSource = join(
    paths.marketplaceRoot,
    "plugins",
    "shannon",
    "skills",
    "shannon",
  );
  await replaceManagedDirectory(
    claudeSkillSource,
    paths.claudeSkillRoot,
    async () => {},
    SHANNON_MANAGED_MARKER_PREFIX,
  );
  output.write("Installed the Claude /shannon skill.\n");
}

export async function uninstallShannonClients({
  home = homedir(),
  env = process.env,
  runner = run,
  codexAvailable,
  dryRun = false,
  output = process.stdout,
} = {}) {
  const paths = shannonInstallPaths({ home, env });
  const managedPaths = [
    paths.toolRoot,
    paths.marketplaceRoot,
    paths.codexSkillRoot,
    paths.claudeSkillRoot,
  ];
  const existing = [];
  for (const destination of managedPaths) {
    if (await validateManagedDestination(destination, SHANNON_MANAGED_MARKER_PREFIX)) {
      existing.push(destination);
    }
  }
  if (dryRun) {
    for (const destination of existing) {
      output.write(`Would remove managed Shannon entry ${destination}.\n`);
    }
    if (existing.length === 0) output.write("No managed Shannon entries found.\n");
    return { removed: [] };
  }

  if (existing.includes(paths.marketplaceRoot) &&
      (codexAvailable ?? commandAvailable("codex", env))) {
    try {
      runner("codex", ["plugin", "remove", SHANNON_PLUGIN, "--json"], { env });
    } catch {
      output.write(`Codex plugin ${SHANNON_PLUGIN} was already absent.\n`);
    }
    try {
      runner("codex", ["plugin", "marketplace", "remove", SHANNON_MARKETPLACE, "--json"], { env });
    } catch {
      output.write(`Codex marketplace ${SHANNON_MARKETPLACE} was already absent.\n`);
    }
  }
  for (const destination of existing) {
    await rm(destination, { recursive: true, force: false });
    output.write(`Removed managed Shannon entry ${destination}.\n`);
  }
  if (existing.length === 0) output.write("No managed Shannon entries found.\n");
  return { removed: existing };
}

function printChoice(label, value, output = process.stdout) {
  output.write(`  ${label.padEnd(18)} ${value}\n`);
}

export function printPlan(options, target, output = process.stdout) {
  output.write("\nInstallation plan\n");
  if (options.updateOnly) printChoice("Mode", "machine authority update", output);
  printChoice("Package", `${INSTALLER_PACKAGE}@${INSTALLER_VERSION}`, output);
  printChoice("Fallback repo", options.repo, output);
  printChoice("Release", options.version, output);
  printChoice("Platform", target, output);
  printChoice("Destination", join(options.installDir, "throttle"), output);
  printChoice("Run setup", options.setup ? "yes" : "no", output);
  printChoice("Credential mode", options.setup ? options.mode : "not configured", output);
  if (options.setup && options.mode === "website") printChoice("Website3", options.websiteUrl, output);
  printChoice("Client entries", options.installClients ? "yes" : "no", output);
  printChoice("Shannon", options.shannon ? SHANNON_PACKAGE_SPEC : "no", output);
  printChoice("Login service", options.service ? "yes" : "no", output);
  printChoice("Start once", options.start ? "yes" : "no", output);
  output.write("\n");
}

async function hasManagedAutoSwarmInstall({ home, env }) {
  const paths = autoSwarmInstallPaths({ home, env });
  // The marketplace root is the authority for both plugin and direct-skill
  // installs. If it is absent, an unrelated user-owned skill with the same
  // name must not block a binary-only update.
  return validateManagedDestination(paths.marketplaceRoot);
}

function printPathHint(installDir) {
  const pathEntries = (process.env.PATH || "").split(process.platform === "win32" ? ";" : ":");
  if (!pathEntries.includes(installDir)) {
    process.stdout.write(`Add ${installDir} to PATH to run throttle from a new shell.\n`);
  }
}

export function setupArgsFor(options) {
  const args = ["setup", "--mode", options.mode];
  if (options.mode === "website") args.push("--website-url", options.websiteUrl);
  if (options.installClients) args.push("--install-clients");
  if (options.shannon) args.push("--with-shannon");
  return args;
}

export async function install(options, runtime = {}) {
  validateOptions(options);
  const target = runtime.target || targetFor();
  const destination = join(options.installDir, "throttle");
  const runtimeHome = runtime.home || homedir();
  const runtimeEnv = runtime.env || process.env;
  printPlan(options, target);

  if (options.dryRun) {
    process.stdout.write("Dry run complete; no files or services were changed.\n");
    return;
  }

  const destinationExists = await pathExists(destination);
  if (destinationExists && !options.force) {
    throw new Error(`${destination} already exists; rerun with --force to replace it`);
  }
  if (destinationExists) {
    const metadata = await lstat(destination);
    if (!metadata.isFile() || metadata.isSymbolicLink()) {
      throw new Error(`refusing to replace non-regular Throttle binary: ${destination}`);
    }
  }

  const bundled = await bundledBinaryFor(target, runtime.bundleRoot || BUNDLED_BINARY_ROOT);
  if (bundled) {
    const requestedVersion = options.version === "latest"
      ? INSTALLER_VERSION
      : options.version.replace(/^v/, "");
    if (requestedVersion !== INSTALLER_VERSION) {
      throw new Error(
        `npm package ${INSTALLER_PACKAGE}@${INSTALLER_VERSION} cannot install requested version ${options.version}`,
      );
    }
    if (options.repo !== DEFAULT_REPO) {
      throw new Error(`bundled private package cannot install a different repository (${options.repo})`);
    }
  } else if (INSTALLER_PACKAGE === "@vibelord/throttle") {
    throw new Error(
      `private npm package is missing its ${target} binary; refuse unauthenticated source fallback`,
    );
  }

  const binaryCurrent = Boolean(
    options.updateOnly && destinationExists && bundled &&
    await sha256File(destination) === bundled.checksum,
  );
  const removeDeprecatedAutoSwarm = options.updateOnly && await hasManagedAutoSwarmInstall({
    home: runtimeHome,
    env: runtimeEnv,
  });

  // The package-identity sidecar travels beside the binary in the bundle and at
  // the install site. It must be reconciled EVEN when the binary is already
  // current (the stale-provenance case: identical binary, wrong/missing sidecar).
  const sidecarDestination = join(dirname(destination), "throttle-install.json");
  const sidecarSource = bundled
    ? join(dirname(bundled.source), "throttle-install.json")
    : undefined;
  const sidecarAvailable = Boolean(sidecarSource) && await pathExists(sidecarSource);

  let backup;
  let sidecarBackup;
  let sidecarReconciled = false;
  let stateTransaction;
  let authorityChildStarted = false;

  // Once the installed binary has begun setup or a daemon lifecycle command,
  // its binary, package sidecar, config, credentials, install identity, and
  // managed client attachments may already be one authority cohort: npm cannot
  // observe Rust's independent durable DM-CONFIG commit boundary. A later
  // optional-client, service, or readiness failure is repairable by rerunning
  // this idempotent installer; restoring predecessor snapshots could instead
  // split that cohort. Drop every rollback artifact at the conservative child
  // invocation boundary, and keep cleanup idempotent so the error path can
  // retry a transient removal without ever rolling the cohort back.
  const discardRollbackState = async () => {
    const cleanupErrors = [];
    if (stateTransaction) {
      try {
        await stateTransaction.commit();
        stateTransaction = undefined;
      } catch (cleanupError) {
        cleanupErrors.push(`installer state snapshot removal failed: ${cleanupError.message}`);
      }
    }
    if (backup) {
      try {
        await rm(backup, { force: true });
        backup = undefined;
      } catch (cleanupError) {
        cleanupErrors.push(`previous binary backup removal failed: ${cleanupError.message}`);
      }
    }
    if (sidecarBackup) {
      try {
        await rm(sidecarBackup, { force: true });
        sidecarBackup = undefined;
      } catch (cleanupError) {
        cleanupErrors.push(`previous sidecar backup removal failed: ${cleanupError.message}`);
      }
    }
    return cleanupErrors;
  };
  // Setup, service installation, and direct daemon start/restart can each
  // publish canonical DM-CONFIG. In particular, the candidate daemon migrates
  // config before serving, so a later readiness failure must never restore an
  // older binary beside that successor schema. Retain rollback ownership only
  // when spawnSync proves that the authority child never started.
  const runAuthorityCommand = async (args) => {
    try {
      run(destination, args, { env: runtimeEnv });
      authorityChildStarted = true;
    } catch (error) {
      authorityChildStarted ||= error?.[RUN_CHILD_STARTED] === true;
      throw error;
    }
    const cleanupErrors = await discardRollbackState();
    if (cleanupErrors.length > 0) {
      throw new Error(
        `${args.join(" ")} succeeded but rollback-state cleanup failed: ${cleanupErrors.join("; ")}`,
      );
    }
  };
  if (options.setup || options.installClients || options.shannon || removeDeprecatedAutoSwarm) {
    const paths = options.updateOnly && removeDeprecatedAutoSwarm
      ? (() => {
          const autoSwarm = autoSwarmInstallPaths({ home: runtimeHome, env: runtimeEnv });
          return [autoSwarm.marketplaceRoot, autoSwarm.codexSkillRoot, autoSwarm.claudeSkillRoot];
        })()
      : undefined;
    stateTransaction = await snapshotInstallerState({
      home: runtimeHome,
      env: runtimeEnv,
      paths,
    });
  }
  if (destinationExists && !binaryCurrent) {
    backup = join(dirname(destination), `.throttle-backup-${randomUUID()}`);
    try {
      await rename(destination, backup);
    } catch (error) {
      if (stateTransaction) await stateTransaction.commit();
      throw error;
    }
  }
  // Back up any existing sidecar so the pair rolls back together with the binary.
  if (sidecarAvailable && await pathExists(sidecarDestination)) {
    sidecarBackup = join(dirname(destination), `.throttle-install-backup-${randomUUID()}.json`);
    try {
      await rename(sidecarDestination, sidecarBackup);
    } catch (error) {
      if (backup) await rename(backup, destination).catch(() => {});
      if (stateTransaction) await stateTransaction.commit();
      throw error;
    }
  }

  try {
    if (bundled) {
      process.stdout.write(`Verified bundled ${target} binary SHA-256 ${bundled.checksum}\n`);
      if (binaryCurrent) {
        process.stdout.write(`Throttle v${INSTALLER_VERSION} is already installed at ${destination}; reconciling the running authority.\n`);
      } else {
        await installBinary(bundled.source, destination);
        process.stdout.write(`Installed Throttle v${INSTALLER_VERSION} at ${destination}\n`);
      }
      // Reconcile the package-identity sidecar on BOTH branches — the
      // binaryCurrent fast path is exactly the stale-provenance case where the
      // binary matches but the sidecar is missing or names the wrong package.
      if (sidecarAvailable) {
        await installSidecar(sidecarSource, sidecarDestination);
        sidecarReconciled = true;
      }
    } else {
      process.stdout.write(`Resolving ${options.repo} ${options.version}...\n`);
      const release = await resolveRelease(options.repo, options.version);
      const tag = release.tag_name;
      const assetName = `throttle-${tag}-${target}.tar.gz`;
      const archiveUrl = releaseAsset(release, assetName);
      const checksumsUrl = releaseAsset(release, "checksums.txt");
      const temporaryRoot = await mkdtemp(join(tmpdir(), "throttle-"));

      try {
        const archivePath = join(temporaryRoot, assetName);
        const checksumsPath = join(temporaryRoot, "checksums.txt");
        process.stdout.write(`Downloading ${assetName}...\n`);
        await Promise.all([
          download(archiveUrl, archivePath, MAX_ARCHIVE_BYTES),
          download(checksumsUrl, checksumsPath, MAX_CHECKSUM_BYTES),
        ]);
        const checksum = await verifyChecksum(archivePath, checksumsPath, assetName);
        process.stdout.write(`Verified SHA-256 ${checksum}\n`);

        const extractionRoot = join(temporaryRoot, "extracted");
        await mkdir(extractionRoot);
        const bundleRoot = `throttle-${tag}-${target}`;
        validateReleaseArchive(archivePath, bundleRoot);
        run("tar", ["-xzf", archivePath, "-C", extractionRoot]);
        const sourceRoot = join(extractionRoot, bundleRoot);
        const source = join(sourceRoot, "throttle");
        const rootMetadata = await lstat(sourceRoot).catch(() => undefined);
        const sourceMetadata = await lstat(source).catch(() => undefined);
        if (!rootMetadata?.isDirectory() || rootMetadata.isSymbolicLink() ||
            !sourceMetadata?.isFile() || sourceMetadata.isSymbolicLink()) {
          throw new Error("release archive did not contain a regular Throttle binary");
        }
        await installBinary(source, destination);
        process.stdout.write(`Installed Throttle ${tag} at ${destination}\n`);
      } finally {
        await rm(temporaryRoot, { recursive: true, force: true });
      }
    }

    if (options.setup) {
      // `throttle setup` owns DM-CONFIG through Rust's independent durable
      // publisher, and canonical DM-CONFIG is intentionally absent from npm's
      // generic rollback snapshot. Once the OS starts the subprocess, npm
      // cannot distinguish a refusal before that publication from a failure
      // one instruction after it. `spawnSync` is synchronous, so no rollback
      // can begin while the child is running: cross the barrier immediately
      // after a successful return, or from the child's nonzero-exit receipt.
      // A spawn error such as ENOENT/EACCES means no setup instruction ran and
      // therefore retains npm's rollback ownership.
      await runAuthorityCommand(setupArgsFor(options));
    }
    if (options.installClients) {
      await installCoreSkills({
        home: runtimeHome,
        env: runtimeEnv,
      });
    }
    if (removeDeprecatedAutoSwarm) {
      await uninstallAutoSwarmClients({
        home: runtimeHome,
        env: runtimeEnv,
      });
    }
    if (options.shannon) {
      await installShannonClients({
        home: runtimeHome,
        env: runtimeEnv,
      });
    }
    if (options.service) {
      await runAuthorityCommand(["service", "install"]);
    } else if (options.start) {
      await runAuthorityCommand([options.updateOnly ? "restart" : "start"]);
    }
    if (options.service || options.start) {
      run(destination, ["doctor", "--production", "--json"], { env: runtimeEnv });
    } else {
      run(destination, ["--version"], { stdio: "ignore", env: runtimeEnv });
    }

    const cleanupErrors = await discardRollbackState();
    for (const cleanupError of cleanupErrors) {
      process.stderr.write(`Warning: ${cleanupError}\n`);
    }
  } catch (error) {
    if (authorityChildStarted) {
      const cleanupErrors = await discardRollbackState();
      if (cleanupErrors.length > 0) {
        throw new Error(
          `${error.message}; runtime authority was preserved but rollback-state cleanup remains incomplete: ${cleanupErrors.join("; ")}`,
        );
      }
      throw error;
    }

    const rollbackErrors = [];
    let binaryRestored = !backup;
    if (!binaryCurrent) {
      await rm(destination, { force: true }).catch((rollbackError) => {
        rollbackErrors.push(`new binary removal failed: ${rollbackError.message}`);
      });
    }
    if (backup) {
      try {
        await rename(backup, destination);
        binaryRestored = true;
      } catch (rollbackError) {
        rollbackErrors.push(`previous binary restore failed: ${rollbackError.message}`);
      }
    }
    // Roll the sidecar back as a pair with the binary — never a new binary
    // beside an old sidecar, or vice versa.
    if (sidecarReconciled) {
      await rm(sidecarDestination, { force: true }).catch((rollbackError) => {
        rollbackErrors.push(`new sidecar removal failed: ${rollbackError.message}`);
      });
    }
    if (sidecarBackup) {
      await rename(sidecarBackup, sidecarDestination).catch((rollbackError) => {
        rollbackErrors.push(`previous sidecar restore failed: ${rollbackError.message}`);
      });
    }
    try {
      if (stateTransaction) await stateTransaction.rollback();
      // If the new service was installed or restarted before its readiness
      // check failed, restore the old executable and state as the active
      // service too.
      if (options.service && backup && binaryRestored) {
        run(destination, ["stop"], { env: runtimeEnv });
        run(destination, ["service", "install"], { env: runtimeEnv });
      }
    } catch (stateError) {
      rollbackErrors.push(`installer state restore failed: ${stateError.message}`);
    }
    if (backup && binaryRestored) {
      process.stderr.write(`Restored previous Throttle binary at ${destination}.\n`);
    }
    if (rollbackErrors.length > 0) {
      throw new Error(`${error.message}; rollback incomplete: ${rollbackErrors.join("; ")}`);
    }
    throw error;
  }

  printPathHint(options.installDir);
  process.stdout.write(`${INSTALLER_PACKAGE} installation complete.\n`);
}

export async function main(argv = process.argv.slice(2)) {
  const parsed = parseArgs(argv);
  if (parsed.help) {
    process.stdout.write(usage());
    return;
  }
  if (parsed.uninstallAutoSwarm || parsed.uninstallShannon) {
    validateUninstallOptions(parsed);
    if (parsed.uninstallAutoSwarm) {
      await uninstallAutoSwarmClients({ dryRun: parsed.dryRun });
    }
    if (parsed.uninstallShannon) {
      const throttlePath = join(parsed.installDir, "throttle");
      if (parsed.dryRun) {
        process.stdout.write(`Would disable the Shannon gateway through ${throttlePath}.\n`);
      } else if (await pathExists(throttlePath)) {
        try {
          run(throttlePath, ["shannon-gateway", "disable"]);
        } catch (error) {
          process.stdout.write(`Could not disable the Shannon gateway: ${error.message}\n`);
        }
      } else {
        process.stdout.write(`Throttle binary not found at ${throttlePath}; gateway configuration was not changed.\n`);
      }
      await uninstallShannonClients({ dryRun: parsed.dryRun });
      if (!parsed.dryRun) {
        process.stdout.write("Restart Throttle to close a running Shannon gateway listener.\n");
      }
    }
    return;
  }
  const options = await collectInteractiveOptions(parsed);
  const updateLock = !options.dryRun
    ? await acquireUpdateLock()
    : undefined;
  try {
    await install(options);
  } finally {
    if (updateLock) await updateLock.release();
  }
}

const invokedPath = process.argv[1]
  ? pathToFileURL(realpathSync(resolve(process.argv[1]))).href
  : "";
if (invokedPath === import.meta.url) {
  main().catch((error) => {
    process.stderr.write(`${INSTALLER_PACKAGE}: ${error.message}\n`);
    process.exitCode = 1;
  });
}
