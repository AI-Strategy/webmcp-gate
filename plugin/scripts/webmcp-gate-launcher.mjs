#!/usr/bin/env node
// Zero-dependency descriptor-pinned launcher for the WebMCP Gate Antigravity Plugin (v0.6.0).
//
// Architectural Rationale & Security Invariants (`RT-15`, `RT-35`, `RT-47`):
// 1. Eliminates bare binary names (`PATH` / Windows CWD binary planting), `..` parent traversal,
//    ambient user-writable fallback paths (`~/.cargo/bin`, `~/.local/bin`, `%LOCALAPPDATA%`), and
//    ALL pre-verification binary execution (`spawnSync(..., ["--help"])` is strictly forbidden).
// 2. Resolves strictly to `${PLUGIN_ROOT}/bin/${BIN_NAME}` (or an explicit absolute
//    `WEBMCP_GATE_PINNED_BINARY_PATH` ONLY when paired with mandatory `WEBMCP_GATE_EXPECTED_SHA256`).
// 3. Walks ancestor-to-leaf via `fs.lstatSync`, rejecting symlinks (`isSymbolicLink()`) and POSIX
//    group/world-writable directories or files (`mode & 0o022`).
// 4. Opens the binary once with `O_RDONLY | O_NOFOLLOW`, verifies `fstat` (`isFile()`, `size`,
//    `dev`, `ino` parity against `lstat`), streams SHA-256 directly from the pinned `fd` compared
//    via `crypto.timingSafeEqual`, and verifies `plugin/bin/webmcp-gate-manifest.json` (including
//    native `node:crypto` Ed25519 signature verification when populated/required).
// 5. Executes `/proc/${process.pid}/fd/${fd}` on Linux or keeps `fd` locked open across `spawn` on
//    Windows/macOS with `cwd: PLUGIN_ROOT_DIR`, `NoDefaultCurrentDirectoryInExePath: "1"`, and
//    explicit `child.on("error", ...)` handling (`RT-47`), while bounding fallback MCP stdin lines
//    at `1 MiB` and guarding non-object JSON-RPC frames (`RT-35`).

import { spawn } from "node:child_process";
import {
  createHash,
  createPublicKey,
  timingSafeEqual,
  verify as verifySignature,
} from "node:crypto";
import * as fs from "node:fs";
import { dirname, isAbsolute, parse, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";

const IS_WINDOWS = process.platform === "win32";
export const BIN_NAME = IS_WINDOWS ? "webmcp-gate.exe" : "webmcp-gate";

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);
export const PLUGIN_ROOT_DIR = resolve(__dirname, "..");
export const DEFAULT_BIN_DIR = resolve(PLUGIN_ROOT_DIR, "bin");
export const DEFAULT_PINNED_BIN = resolve(DEFAULT_BIN_DIR, BIN_NAME);
export const DEFAULT_MANIFEST_PATH = resolve(
  DEFAULT_BIN_DIR,
  "webmcp-gate-manifest.json",
);

/**
 * Hardcoded root Ed25519 SPKI verifying key for official `plugin/bin/webmcp-gate-manifest.json`
 * releases (`RT2-16`). Prevents self-signed manifest substitution via untrusted
 * `manifest.releasePublicKeyPem` fields. Maintainers rotate this constant alongside
 * the `WEBMCP_GATE_RELEASE_SIGNING_KEY_PEM` CI secret.
 */
export const PINNED_RELEASE_PUBLIC_KEY_PEM = [
  "-----BEGIN PUBLIC KEY-----",
  "MCowBQYDK2VwAyEAa3IG37BGwS4uVVlSa88vNjjWRExJGFPzLtVKiwO8Eoo=",
  "-----END PUBLIC KEY-----",
].join("\n");

const SHA256_HEX_RE = /^[0-9a-fA-F]{64}$/;
const MAX_MANIFEST_BYTES = 64 * 1024;
const STREAM_CHUNK_BYTES = 64 * 1024;
export const MAX_FALLBACK_LINE_BYTES = 1024 * 1024; // 1 MiB cap (`RT-35`)

const SUPPORTED_FALLBACK_VERSIONS = [
  "2025-11-25",
  "2025-06-18",
  "2025-03-26",
  "2024-11-05",
];

function safeCloseFd(fd) {
  if (typeof fd === "number" && fd >= 0) {
    try {
      fs.closeSync(fd);
    } catch {
      // Ignore double-close errors during teardown.
    }
  }
}

function hasParentTraversalSegment(rawPath) {
  return String(rawPath)
    .split(/[\\/]+/)
    .some((seg) => seg === "..");
}

function isPathInsideBase(baseDir, candidatePath) {
  const rel = relative(baseDir, candidatePath);
  return (
    rel.length > 0 &&
    rel !== ".." &&
    !rel.startsWith(`..${sep}`) &&
    !rel.startsWith("../") &&
    !rel.startsWith("..\\") &&
    !isAbsolute(rel)
  );
}

/**
 * Deterministic RFC 8785-style lexicographical JSON serializer used as the canonical signing
 * preimage for `webmcp-gate-manifest.json` Ed25519 signature verification.
 */
export function canonicalizeManifestPayload(manifest) {
  const canonicalizeValue = (val) => {
    if (val === null || typeof val !== "object") {
      return JSON.stringify(val);
    }
    if (Array.isArray(val)) {
      return (
        "[" +
        val
          .map((item) => canonicalizeValue(item === undefined ? null : item))
          .join(",") +
        "]"
      );
    }
    const keys = Object.keys(val)
      .filter((k) => val[k] !== undefined)
      .sort();
    return (
      "{" +
      keys
        .map((k) => JSON.stringify(k) + ":" + canonicalizeValue(val[k]))
        .join(",") +
      "}"
    );
  };

  return canonicalizeValue({
    schemaVersion: manifest.schemaVersion,
    packageVersion: manifest.packageVersion,
    hashAlgorithm: manifest.hashAlgorithm,
    signatureAlgorithm: manifest.signatureAlgorithm,
    targets: manifest.targets,
  });
}

/**
 * Walks ancestor-to-leaf from `baseDir` down to `targetPath` via `fs.lstatSync`, rejecting any
 * symlink (`isSymbolicLink()`) and any POSIX group/world-writable directory or file (`mode & 0o022`).
 */
export function assertNoSymlinkOrWritableAncestors(
  baseDir,
  targetPath,
  checkPosixPerms = !IS_WINDOWS,
) {
  const resolvedBase = resolve(baseDir);
  const resolvedTarget = resolve(targetPath);

  if (
    resolvedBase !== resolvedTarget &&
    !isPathInsideBase(resolvedBase, resolvedTarget)
  ) {
    throw new Error(
      `Target binary '${resolvedTarget}' escapes pinned base directory '${resolvedBase}'`,
    );
  }

  // Also check any non-root parent directories above `resolvedBase` for symlink substitution
  // without applying `0o022` checks to OS sticky roots like `/tmp`.
  const parsed = parse(resolvedBase);
  const preSegments = resolvedBase
    .slice(parsed.root.length)
    .split(sep)
    .filter((s) => s.length > 0);
  let cursor = parsed.root;
  for (const seg of preSegments) {
    cursor = resolve(cursor, seg);
    if (cursor === resolvedBase) {
      break;
    }
    let ancestorStat;
    try {
      ancestorStat = fs.lstatSync(cursor);
    } catch (err) {
      if (err && (err.code === "EACCES" || err.code === "EPERM")) {
        continue;
      }
      throw err;
    }
    // Allow OS-level `/var` or `/tmp` top-level system symlinks on macOS (`preSegments[0]`),
    // while rejecting symlinks on deeper user/workspace directories.
    const isTopLevelSystemLink =
      process.platform === "darwin" &&
      cursor === resolve(parsed.root, preSegments[0]) &&
      (preSegments[0] === "var" ||
        preSegments[0] === "tmp" ||
        preSegments[0] === "etc");
    if (ancestorStat.isSymbolicLink() && !isTopLevelSystemLink) {
      throw new Error(
        `Refusing symlinked ancestor directory '${cursor}' along binary path`,
      );
    }
  }

  const relSegments =
    resolvedBase === resolvedTarget
      ? []
      : relative(resolvedBase, resolvedTarget)
          .split(sep)
          .filter((s) => s.length > 0);

  const chain = [resolvedBase];
  let stepPath = resolvedBase;
  for (const seg of relSegments) {
    if (seg === "." || seg === "..") {
      throw new Error(`Forbidden traversal segment '${seg}' in binary path`);
    }
    stepPath = resolve(stepPath, seg);
    chain.push(stepPath);
  }

  let leafStat = null;
  for (let i = 0; i < chain.length; i += 1) {
    const current = chain[i];
    const isLeaf = i === chain.length - 1;
    const st = fs.lstatSync(current);
    if (st.isSymbolicLink()) {
      throw new Error(`Refusing symbolic link '${current}' (` + "RT-15)");
    }
    if (isLeaf) {
      if (!st.isFile()) {
        throw new Error(`Pinned binary target '${current}' is not a regular file`);
      }
      if (st.size <= 0) {
        throw new Error(`Pinned binary target '${current}' is empty`);
      }
      leafStat = st;
    } else if (!st.isDirectory()) {
      throw new Error(`Ancestor '${current}' is not a directory`);
    }

    if (checkPosixPerms && (st.mode & 0o022) !== 0) {
      throw new Error(
        `Refusing group/world-writable path '${current}' (mode 0o${(st.mode & 0o777).toString(8)})`,
      );
    }
  }

  return leafStat;
}

function readSmallNoFollowUtf8File(filePath, maxBytes) {
  const lstat = fs.lstatSync(filePath);
  if (lstat.isSymbolicLink() || !lstat.isFile()) {
    throw new Error(`Manifest '${filePath}' must be a non-symlink regular file`);
  }
  if (!IS_WINDOWS && (lstat.mode & 0o022) !== 0) {
    throw new Error(`Manifest '${filePath}' must not be group/world-writable`);
  }
  if (lstat.size <= 0 || lstat.size > maxBytes) {
    throw new Error(
      `Manifest '${filePath}' size ${lstat.size} exceeds allowed range 1..=${maxBytes}`,
    );
  }
  const openFlags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0);
  const fd = fs.openSync(filePath, openFlags);
  try {
    const fstat = fs.fstatSync(fd);
    if (
      !fstat.isFile() ||
      fstat.size !== lstat.size ||
      fstat.dev !== lstat.dev ||
      (lstat.ino !== 0 && fstat.ino !== lstat.ino)
    ) {
      throw new Error(`TOCTOU inode/device mismatch while opening '${filePath}'`);
    }
    const buf = Buffer.alloc(fstat.size);
    let offset = 0;
    while (offset < fstat.size) {
      const n = fs.readSync(fd, buf, offset, fstat.size - offset, offset);
      if (n <= 0) break;
      offset += n;
    }
    if (offset !== fstat.size) {
      throw new Error(`Short read on manifest '${filePath}'`);
    }
    return buf.toString("utf8");
  } finally {
    safeCloseFd(fd);
  }
}

/**
 * Loads and verifies `webmcp-gate-manifest.json` (including Ed25519 signature verification when
 * signature/public-key metadata is populated or required by `WEBMCP_GATE_REQUIRE_MANIFEST_SIGNATURE=1`).
 */
export function loadAndVerifyReleaseManifest(
  manifestPath = DEFAULT_MANIFEST_PATH,
  env = process.env,
  platformKey = `${process.platform}-${process.arch}`,
  expectedBinaryName = BIN_NAME,
) {
  const rawJson = readSmallNoFollowUtf8File(manifestPath, MAX_MANIFEST_BYTES);
  let manifest;
  try {
    manifest = JSON.parse(rawJson);
  } catch (err) {
    throw new Error(`Invalid JSON in '${manifestPath}': ${err.message}`);
  }
  if (
    typeof manifest !== "object" ||
    manifest === null ||
    Array.isArray(manifest) ||
    manifest.schemaVersion !== "webmcp-gate.binary-manifest.v1" ||
    manifest.hashAlgorithm !== "sha256" ||
    manifest.signatureAlgorithm !== "ed25519" ||
    typeof manifest.targets !== "object" ||
    manifest.targets === null
  ) {
    throw new Error(`Malformed binary manifest schema in '${manifestPath}'`);
  }

  const envPubKeyPem = String(
    env.WEBMCP_GATE_RELEASE_PUBLIC_KEY_PEM || "",
  ).trim();
  const manifestPubKeyPem = String(manifest.releasePublicKeyPem || "").trim();
  const isDefaultPluginManifest = resolve(manifestPath) === DEFAULT_MANIFEST_PATH;

  // RT2-16: Pin the authoritative root Ed25519 verifying key for the default plugin manifest
  // (or whenever WEBMCP_GATE_RELEASE_PUBLIC_KEY_PEM is explicitly supplied), preventing an
  // attacker from self-signing a tampered manifest with an arbitrary embedded public key.
  let configuredPubKeyPem = "";
  if (envPubKeyPem.length > 0) {
    if (manifestPubKeyPem.length > 0 && manifestPubKeyPem !== envPubKeyPem) {
      throw new Error(
        "Manifest releasePublicKeyPem does not match pinned WEBMCP_GATE_RELEASE_PUBLIC_KEY_PEM trust anchor (RT2-16)",
      );
    }
    configuredPubKeyPem = envPubKeyPem;
  } else if (isDefaultPluginManifest && PINNED_RELEASE_PUBLIC_KEY_PEM.length > 0) {
    if (
      manifestPubKeyPem.length > 0 &&
      manifestPubKeyPem !== PINNED_RELEASE_PUBLIC_KEY_PEM
    ) {
      throw new Error(
        "Manifest releasePublicKeyPem does not match hardcoded PINNED_RELEASE_PUBLIC_KEY_PEM root trust anchor (RT2-16)",
      );
    }
    configuredPubKeyPem = PINNED_RELEASE_PUBLIC_KEY_PEM;
  } else {
    configuredPubKeyPem = manifestPubKeyPem;
  }
  let signatureB64 = String(manifest.manifestSignatureBase64 || "").trim();
  const detachedSigPath = `${manifestPath}.sig`;
  if (!signatureB64) {
    try {
      const sigStat = fs.lstatSync(detachedSigPath);
      if (sigStat.isSymbolicLink()) {
        throw new Error(`Refusing symlinked signature file '${detachedSigPath}'`);
      }
      if (sigStat.isFile()) {
        signatureB64 = readSmallNoFollowUtf8File(detachedSigPath, 4096).trim();
      }
    } catch (err) {
      if (err && err.code !== "ENOENT") {
        throw err;
      }
    }
  }

  const requireSignature =
    env.WEBMCP_GATE_REQUIRE_MANIFEST_SIGNATURE === "1" ||
    configuredPubKeyPem.length > 0 ||
    signatureB64.length > 0;

  if (requireSignature) {
    if (!configuredPubKeyPem || !signatureB64) {
      throw new Error(
        "Ed25519 manifest signature verification requires both releasePublicKeyPem and manifestSignatureBase64",
      );
    }
    const pubKey = createPublicKey(configuredPubKeyPem);
    if (pubKey.asymmetricKeyType !== "ed25519") {
      throw new Error(
        `Manifest verifying key must be 'ed25519', got '${pubKey.asymmetricKeyType}'`,
      );
    }
    const sigBytes = Buffer.from(signatureB64, "base64");
    if (sigBytes.length !== 64) {
      throw new Error("Ed25519 manifest signature must decode to exactly 64 bytes");
    }
    const canonicalPayload = Buffer.from(
      canonicalizeManifestPayload(manifest),
      "utf8",
    );
    const sigOk = verifySignature(null, canonicalPayload, pubKey, sigBytes);
    if (!sigOk) {
      throw new Error("Ed25519 signature verification FAILED for release manifest");
    }
  }

  const targetEntry = Object.hasOwn(manifest.targets, platformKey)
    ? manifest.targets[platformKey]
    : null;
  if (!targetEntry || typeof targetEntry !== "object") {
    return null;
  }
  if (targetEntry.binary !== expectedBinaryName) {
    throw new Error(
      `Manifest target '${platformKey}' binary '${targetEntry.binary}' mismatched expected '${expectedBinaryName}'`,
    );
  }
  if (typeof targetEntry.sha256 !== "string" || !targetEntry.sha256) {
    return null;
  }
  if (!SHA256_HEX_RE.test(targetEntry.sha256)) {
    throw new Error(
      `Manifest target '${platformKey}' contains malformed sha256 digest`,
    );
  }
  const sizeBytes =
    targetEntry.sizeBytes === null || targetEntry.sizeBytes === undefined
      ? null
      : targetEntry.sizeBytes;
  if (
    sizeBytes !== null &&
    (!Number.isSafeInteger(sizeBytes) || sizeBytes <= 0)
  ) {
    throw new Error(
      `Manifest target '${platformKey}' contains invalid sizeBytes`,
    );
  }

  return {
    sha256Hex: targetEntry.sha256.toLowerCase(),
    sizeBytes,
  };
}

/**
 * Opens `binPath` once with `O_RDONLY | O_NOFOLLOW`, validates `fstat` (`dev`/`ino`/`size`)
 * against `leafLstat`, streams SHA-256 directly from `fd`, and compares in constant time via
 * `crypto.timingSafeEqual`. Returns the still-open verified `fd` (caller MUST hold open across
 * `spawn` or close on teardown).
 */
export function openAndVerifyBinaryDescriptor(
  binPath,
  leafLstat,
  expectedSha256Hex,
  expectedSizeBytes = null,
) {
  if (
    typeof expectedSha256Hex !== "string" ||
    !SHA256_HEX_RE.test(expectedSha256Hex)
  ) {
    throw new Error(
      "Missing or malformed expected 64-hex SHA-256 digest for pinned binary verification",
    );
  }
  const expectedDigestBuf = Buffer.from(expectedSha256Hex.toLowerCase(), "hex");

  const openFlags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0);
  const fd = fs.openSync(binPath, openFlags);
  try {
    const fstat = fs.fstatSync(fd);
    if (!fstat.isFile()) {
      throw new Error(`Opened descriptor for '${binPath}' is not a regular file`);
    }
    if (
      fstat.size !== leafLstat.size ||
      fstat.dev !== leafLstat.dev ||
      (leafLstat.ino !== 0 && fstat.ino !== leafLstat.ino)
    ) {
      throw new Error(
        `TOCTOU substitution detected on '${binPath}' between lstat and O_NOFOLLOW open`,
      );
    }
    if (expectedSizeBytes !== null && fstat.size !== expectedSizeBytes) {
      throw new Error(
        `Binary size mismatch on '${binPath}': expected ${expectedSizeBytes} bytes, observed ${fstat.size} bytes`,
      );
    }

    const hasher = createHash("sha256");
    const chunkBuf = Buffer.allocUnsafe(STREAM_CHUNK_BYTES);
    let offset = 0;
    while (offset < fstat.size) {
      const toRead = Math.min(chunkBuf.length, fstat.size - offset);
      const n = fs.readSync(fd, chunkBuf, 0, toRead, offset);
      if (n <= 0) {
        break;
      }
      hasher.update(chunkBuf.subarray(0, n));
      offset += n;
    }
    if (offset !== fstat.size) {
      throw new Error(
        `Short descriptor read while hashing '${binPath}' (${offset}/${fstat.size} bytes)`,
      );
    }

    const actualDigestBuf = hasher.digest();
    if (
      actualDigestBuf.length !== expectedDigestBuf.length ||
      !timingSafeEqual(actualDigestBuf, expectedDigestBuf)
    ) {
      throw new Error(
        `SHA-256 integrity verification FAILED for '${binPath}' (RT-15)`,
      );
    }

    return fd;
  } catch (err) {
    safeCloseFd(fd);
    throw err;
  }
}

/**
 * Resolves and verifies the descriptor-pinned `webmcp-gate` executable (`RT-15`).
 *
 * Returns:
 * - `{ status: "missing" }` ONLY when no `WEBMCP_GATE_PINNED_BINARY_PATH` override is configured
 *   and `${PLUGIN_ROOT}/bin/${BIN_NAME}` is genuinely absent (`ENOENT`, not a broken symlink).
 * - `{ status: "verified", fd, binPath, execTarget }` when all path, `lstat`/`fstat`, signature,
 *   and constant-time SHA-256 checks succeed.
 * - Throws an `Error` (fail-closed) on any symlink, traversal, writable directory, missing pinned
 *   hash, invalid signature, or digest mismatch.
 */
export function resolveAndVerifyPinnedBinary(
  env = process.env,
  pluginRootDir = PLUGIN_ROOT_DIR,
) {
  if (env.WEBMCP_GATE_BIN) {
    throw new Error(
      "Legacy unpinned WEBMCP_GATE_BIN is retired (RT-15); place binary in ${PLUGIN_ROOT}/bin/ with webmcp-gate-manifest.json or set WEBMCP_GATE_PINNED_BINARY_PATH + WEBMCP_GATE_EXPECTED_SHA256",
    );
  }

  const rawOverride = env.WEBMCP_GATE_PINNED_BINARY_PATH;
  const rawExpectedSha = env.WEBMCP_GATE_EXPECTED_SHA256;

  if (rawOverride !== undefined && String(rawOverride).trim() !== "") {
    const trimmedPath = String(rawOverride).trim();
    if (hasParentTraversalSegment(trimmedPath) || !isAbsolute(trimmedPath)) {
      throw new Error(
        "WEBMCP_GATE_PINNED_BINARY_PATH must be a normalized absolute path without '..' traversal segments",
      );
    }
    const trimmedSha = String(rawExpectedSha || "").trim();
    if (!SHA256_HEX_RE.test(trimmedSha)) {
      throw new Error(
        "WEBMCP_GATE_PINNED_BINARY_PATH requires a mandatory 64-hex WEBMCP_GATE_EXPECTED_SHA256 digest",
      );
    }
    const resolvedOverride = resolve(trimmedPath);
    const baseForCheck = isPathInsideBase(pluginRootDir, resolvedOverride)
      ? pluginRootDir
      : dirname(resolvedOverride);
    const leafLstat = assertNoSymlinkOrWritableAncestors(
      baseForCheck,
      resolvedOverride,
    );
    const fd = openAndVerifyBinaryDescriptor(
      resolvedOverride,
      leafLstat,
      trimmedSha,
      null,
    );
    const execTarget =
      process.platform === "linux"
        ? `/proc/${process.pid}/fd/${fd}`
        : resolvedOverride;
    return {
      status: "verified",
      fd,
      binPath: resolvedOverride,
      execTarget,
    };
  }

  const pinnedBinDir = resolve(pluginRootDir, "bin");
  const pinnedBinPath = resolve(pinnedBinDir, BIN_NAME);
  if (!isPathInsideBase(pluginRootDir, pinnedBinPath)) {
    throw new Error("Resolved binary path escaped PLUGIN_ROOT_DIR");
  }

  // Distinguish genuine absence (`ENOENT`) from broken symlinks (`lstatSync` succeeds on broken symlinks!).
  try {
    const dirStat = fs.lstatSync(pinnedBinDir);
    if (dirStat.isSymbolicLink()) {
      throw new Error(`Refusing symbolic link '${pinnedBinDir}' (RT-15)`);
    }
  } catch (err) {
    if (err && err.code === "ENOENT") {
      return { status: "missing" };
    }
    throw err;
  }

  try {
    const probeLeafStat = fs.lstatSync(pinnedBinPath);
    if (probeLeafStat.isSymbolicLink()) {
      throw new Error(`Refusing symbolic link '${pinnedBinPath}' (RT-15)`);
    }
  } catch (err) {
    if (err && err.code === "ENOENT") {
      return { status: "missing" };
    }
    throw err;
  }

  const leafLstat = assertNoSymlinkOrWritableAncestors(
    pluginRootDir,
    pinnedBinPath,
  );

  const manifestPath = resolve(pinnedBinDir, "webmcp-gate-manifest.json");
  let manifestMeta = null;
  try {
    manifestMeta = loadAndVerifyReleaseManifest(manifestPath, env);
  } catch (err) {
    if (!(err && err.code === "ENOENT" && rawExpectedSha)) {
      throw err;
    }
  }

  let expectedSha = null;
  let expectedSize = null;
  if (rawExpectedSha !== undefined && String(rawExpectedSha).trim() !== "") {
    const trimmedSha = String(rawExpectedSha).trim();
    if (!SHA256_HEX_RE.test(trimmedSha)) {
      throw new Error(
        "WEBMCP_GATE_EXPECTED_SHA256 must be exactly 64 hexadecimal characters",
      );
    }
    expectedSha = trimmedSha.toLowerCase();
    if (manifestMeta && manifestMeta.sha256Hex !== expectedSha) {
      throw new Error(
        "WEBMCP_GATE_EXPECTED_SHA256 mismatched signed webmcp-gate-manifest.json digest",
      );
    }
    expectedSize = manifestMeta ? manifestMeta.sizeBytes : null;
  } else if (manifestMeta) {
    expectedSha = manifestMeta.sha256Hex;
    expectedSize = manifestMeta.sizeBytes;
  } else {
    throw new Error(
      `Refusing to execute unverified binary '${pinnedBinPath}': populate target sha256 in '${manifestPath}' or set WEBMCP_GATE_EXPECTED_SHA256`,
    );
  }

  const fd = openAndVerifyBinaryDescriptor(
    pinnedBinPath,
    leafLstat,
    expectedSha,
    expectedSize,
  );
  const execTarget =
    process.platform === "linux"
      ? `/proc/${process.pid}/fd/${fd}`
      : pinnedBinPath;
  return {
    status: "verified",
    fd,
    binPath: pinnedBinPath,
    execTarget,
  };
}

/**
 * Evaluates a single bounded JSON-RPC line in fallback doctor MCP mode (`RT-35`, `RT-47`).
 * Returns a serialized JSON-RPC response string (without trailing newline) or `null` for notifications.
 */
export function handleFallbackJsonRpcLine(rawLine) {
  if (Buffer.byteLength(rawLine, "utf8") > MAX_FALLBACK_LINE_BYTES) {
    return JSON.stringify({
      jsonrpc: "2.0",
      id: null,
      error: {
        code: -32600,
        message: "Invalid Request: JSON-RPC line exceeds 1 MiB safety cap",
      },
    });
  }

  const trimmed = rawLine.trim();
  if (!trimmed) {
    return null;
  }

  let req;
  try {
    req = JSON.parse(trimmed);
  } catch {
    return JSON.stringify({
      jsonrpc: "2.0",
      id: null,
      error: {
        code: -32700,
        message: "Parse error: invalid JSON payload",
      },
    });
  }

  if (typeof req !== "object" || req === null || Array.isArray(req)) {
    return JSON.stringify({
      jsonrpc: "2.0",
      id: null,
      error: {
        code: -32600,
        message: "Invalid Request: JSON-RPC payload must be a JSON object",
      },
    });
  }

  if (req.id === undefined || req.method === "notifications/initialized") {
    return null;
  }

  let result;
  if (req.method === "initialize") {
    const requested = req.params?.protocolVersion;
    const protocolVersion = SUPPORTED_FALLBACK_VERSIONS.includes(requested)
      ? requested
      : SUPPORTED_FALLBACK_VERSIONS[0];
    result = {
      protocolVersion,
      capabilities: { tools: {} },
      serverInfo: { name: "webmcp-gate", version: "0.6.0-fallback" },
    };
  } else if (req.method === "tools/list") {
    result = {
      tools: [
        {
          name: "webmcp_doctor",
          description: "Report webmcp-gate pinned binary setup instructions.",
          inputSchema: { type: "object", properties: {} },
        },
      ],
    };
  } else {
    result = {
      content: [
        {
          type: "text",
          text: JSON.stringify({
            status: "binary_setup_required",
            install_command:
              "cargo build --release --locked  # copy binary into plugin/bin/ and record its SHA-256 in plugin/bin/webmcp-gate-manifest.json",
          }),
        },
      ],
      isError: true,
    };
  }

  return JSON.stringify({ jsonrpc: "2.0", id: req.id, result });
}

function runFallbackMcp() {
  let buffer = Buffer.alloc(0);
  let discardingOversizeLine = false;

  const emitOversizeError = () => {
    process.stdout.write(
      JSON.stringify({
        jsonrpc: "2.0",
        id: null,
        error: {
          code: -32600,
          message: "Invalid Request: JSON-RPC line exceeds 1 MiB safety cap",
        },
      }) + "\n",
    );
  };

  process.stdin.on("data", (chunk) => {
    const incoming = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    let cursor = 0;

    while (cursor < incoming.length) {
      const nlIdx = incoming.indexOf(0x0a, cursor); // '\n'

      if (discardingOversizeLine) {
        if (nlIdx === -1) {
          return;
        }
        discardingOversizeLine = false;
        cursor = nlIdx + 1;
        continue;
      }

      const sliceEnd = nlIdx === -1 ? incoming.length : nlIdx;
      const segment = incoming.subarray(cursor, sliceEnd);

      if (buffer.length + segment.length > MAX_FALLBACK_LINE_BYTES) {
        buffer = Buffer.alloc(0);
        if (nlIdx === -1) {
          discardingOversizeLine = true;
          emitOversizeError();
          return;
        }
        emitOversizeError();
        cursor = nlIdx + 1;
        continue;
      }

      if (nlIdx === -1) {
        buffer =
          buffer.length === 0 ? Buffer.from(segment) : Buffer.concat([buffer, segment]);
        return;
      }

      const fullLineBuf =
        buffer.length === 0 ? segment : Buffer.concat([buffer, segment]);
      buffer = Buffer.alloc(0);
      cursor = nlIdx + 1;

      const response = handleFallbackJsonRpcLine(fullLineBuf.toString("utf8"));
      if (response !== null) {
        process.stdout.write(response + "\n");
      }
    }
  });

  process.stdin.on("end", () => {
    if (!discardingOversizeLine && buffer.length > 0) {
      const response = handleFallbackJsonRpcLine(buffer.toString("utf8"));
      buffer = Buffer.alloc(0);
      if (response !== null) {
        process.stdout.write(response + "\n");
      }
    }
  });
}

const DYNAMIC_LINKER_ENV_RE = /^(?:LD_|DYLD_)/i;

/**
 * Scrubs dynamic-linker injection variables (`LD_*`, `DYLD_*`), `NODE_OPTIONS`, `IFS`, and
 * retired `WEBMCP_GATE_BIN` before spawning the verified binary (`RT2-16`).
 */
export function buildSanitizedChildEnv(parentEnv) {
  const cleanEnv = {};
  for (const [key, value] of Object.entries(parentEnv || {})) {
    if (
      key === "WEBMCP_GATE_BIN" ||
      key === "NODE_OPTIONS" ||
      key === "IFS" ||
      DYNAMIC_LINKER_ENV_RE.test(key)
    ) {
      continue;
    }
    cleanEnv[key] = value;
  }
  cleanEnv.NoDefaultCurrentDirectoryInExePath = "1";
  return cleanEnv;
}

function main() {
  const subcommand = process.argv[2] || "mcp";
  let resolution;
  try {
    resolution = resolveAndVerifyPinnedBinary(process.env, PLUGIN_ROOT_DIR);
  } catch (err) {
    process.stderr.write(
      `webmcp-gate security gate rejected binary launch: ${err.message}\n`,
    );
    process.exit(1);
  }

  if (resolution.status === "missing") {
    if (subcommand === "mcp") {
      runFallbackMcp();
      return;
    }
    process.stderr.write(
      `webmcp-gate pinned binary not found at '${DEFAULT_PINNED_BIN}'; build with 'cargo build --release --locked' and populate '${DEFAULT_MANIFEST_PATH}'.\n`,
    );
    process.exit(1);
  }

  const { fd, execTarget } = resolution;
  const child = spawn(execTarget, process.argv.slice(2), {
    cwd: PLUGIN_ROOT_DIR,
    env: buildSanitizedChildEnv(process.env),
    stdio: "inherit",
    windowsHide: true,
  });

  child.on("error", (err) => {
    safeCloseFd(fd);
    process.stderr.write(`webmcp-gate spawn error: ${err.message}\n`);
    process.exit(1);
  });

  child.on("exit", (code, signal) => {
    safeCloseFd(fd);
    if (signal) {
      process.exit(1);
    }
    process.exit(code ?? 1);
  });
}

const isDirectEntrypoint =
  process.argv[1] !== undefined && resolve(process.argv[1]) === __filename;
if (isDirectEntrypoint) {
  main();
}
