#!/usr/bin/env node
/**
 * Comprehensive unit & subprocess tests for `plugin/scripts/webmcp-gate-launcher.mjs`
 * covering `RT-15`, `RT-35`, and `RT-47` security invariants:
 * - Ancestor/leaf path validation (traversal, escape, non-file, empty file, symlink)
 * - Release manifest schema, Ed25519 signature, non-Ed25519 key, bad sig length, target checks
 * - Descriptor-pinned O_NOFOLLOW streaming SHA-256 (including >64 KiB multi-chunk), size & TOCTOU checks
 * - Pinned binary resolution (legacy WEBMCP_GATE_BIN ban, override path+SHA, default pluginRootDir)
 * - Fallback MCP JSON-RPC framing (1 MiB cap, invalid JSON, non-object, notifications, initialize, tools/list, tools/call)
 * - Subprocess `main()` execution (security gate rejection, verified binary spawn, fallback stdio streaming)
 */

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import {
  createHash,
  createPublicKey,
  generateKeyPairSync,
  sign as signData,
} from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import { dirname, join, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  BIN_NAME,
  DEFAULT_PINNED_BIN,
  MAX_FALLBACK_LINE_BYTES,
  PINNED_RELEASE_PUBLIC_KEY_PEM,
  assertNoSymlinkOrWritableAncestors,
  canonicalizeManifestPayload,
  handleFallbackJsonRpcLine,
  loadAndVerifyReleaseManifest,
  openAndVerifyBinaryDescriptor,
  resolveAndVerifyPinnedBinary,
} from "../plugin/scripts/webmcp-gate-launcher.mjs";

const __dirname = dirname(fileURLToPath(import.meta.url));
const LAUNCHER_SCRIPT = resolve(
  __dirname,
  "../plugin/scripts/webmcp-gate-launcher.mjs",
);

function sha256File(filePath) {
  const hash = createHash("sha256");
  hash.update(fs.readFileSync(filePath));
  return hash.digest("hex");
}

function makeTempDir(prefix = "webmcp-launcher-test-") {
  return fs.mkdtempSync(join(os.tmpdir(), prefix));
}

function makeSignedManifest(targetEntries, keyPair) {
  const manifest = {
    schemaVersion: "webmcp-gate.binary-manifest.v1",
    packageVersion: "0.6.1",
    hashAlgorithm: "sha256",
    signatureAlgorithm: "ed25519",
    releasePublicKeyPem: keyPair.publicKey
      .export({ type: "spki", format: "pem" })
      .toString()
      .trim(),
    manifestSignatureBase64: "",
    targets: targetEntries,
  };
  const preimage = Buffer.from(canonicalizeManifestPayload(manifest), "utf8");
  manifest.manifestSignatureBase64 = signData(
    null,
    preimage,
    keyPair.privateKey,
  ).toString("base64");
  return manifest;
}

test("assertNoSymlinkOrWritableAncestors validates regular files and rejects escapes, dirs, and empty files", () => {
  const tmpDir = makeTempDir();
  try {
    const subDir = join(tmpDir, "bin");
    fs.mkdirSync(subDir, { recursive: true });
    const binPath = join(subDir, "fake.bin");
    fs.writeFileSync(binPath, Buffer.from("hello-binary"));

    const st = assertNoSymlinkOrWritableAncestors(tmpDir, binPath, false);
    assert.equal(st.isFile(), true);
    assert.equal(st.size, 12);

    // Path escaping base directory
    const outsideDir = makeTempDir("webmcp-outside-");
    try {
      const outsideFile = join(outsideDir, "outside.bin");
      fs.writeFileSync(outsideFile, Buffer.from("outside"));
      assert.throws(
        () => assertNoSymlinkOrWritableAncestors(tmpDir, outsideFile, false),
        /escapes pinned base directory/,
      );
    } finally {
      fs.rmSync(outsideDir, { recursive: true, force: true });
    }

    // Target is a directory, not a regular file
    assert.throws(
      () => assertNoSymlinkOrWritableAncestors(tmpDir, subDir, false),
      /is not a regular file/,
    );

    // Target is an empty file
    const emptyFile = join(subDir, "empty.bin");
    fs.writeFileSync(emptyFile, Buffer.alloc(0));
    assert.throws(
      () => assertNoSymlinkOrWritableAncestors(tmpDir, emptyFile, false),
      /is empty/,
    );

    // Symlink rejection (when OS allows creating symlinks)
    const linkPath = join(subDir, "link.bin");
    let symlinkCreated = false;
    try {
      fs.symlinkSync(binPath, linkPath);
      symlinkCreated = true;
    } catch {
      // Unprivileged Windows environments may disallow symlinks (EPERM)
    }
    if (symlinkCreated) {
      assert.throws(
        () => assertNoSymlinkOrWritableAncestors(tmpDir, linkPath, false),
        /Refusing symbolic link/,
      );
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("loadAndVerifyReleaseManifest rejects malformed JSON, schemas, keys, signatures, and targets", () => {
  const tmpDir = makeTempDir();
  try {
    // Non-file manifest (directory)
    const dirManifest = join(tmpDir, "dir-manifest");
    fs.mkdirSync(dirManifest);
    assert.throws(
      () => loadAndVerifyReleaseManifest(dirManifest, {}),
      /must be a non-symlink regular file/,
    );

    // Empty manifest
    const emptyManifest = join(tmpDir, "empty.json");
    fs.writeFileSync(emptyManifest, "");
    assert.throws(
      () => loadAndVerifyReleaseManifest(emptyManifest, {}),
      /exceeds allowed range/,
    );

    // Invalid JSON
    const badJson = join(tmpDir, "bad.json");
    fs.writeFileSync(badJson, "{not-json");
    assert.throws(
      () => loadAndVerifyReleaseManifest(badJson, {}),
      /Invalid JSON/,
    );

    // Malformed schema
    const badSchema = join(tmpDir, "bad-schema.json");
    fs.writeFileSync(badSchema, JSON.stringify({ schemaVersion: "wrong" }));
    assert.throws(
      () => loadAndVerifyReleaseManifest(badSchema, {}),
      /Malformed binary manifest schema/,
    );

    const baseManifest = {
      schemaVersion: "webmcp-gate.binary-manifest.v1",
      packageVersion: "0.6.1",
      hashAlgorithm: "sha256",
      signatureAlgorithm: "ed25519",
      releasePublicKeyPem: "",
      manifestSignatureBase64: "",
      targets: {
        "linux-x64": {
          binary: "webmcp-gate",
          sha256: "a".repeat(64),
          sizeBytes: 1234,
        },
        "darwin-arm64": {
          binary: "webmcp-gate",
          sha256: "",
          sizeBytes: null,
        },
      },
    };
    const unsignedPath = join(tmpDir, "unsigned.json");
    fs.writeFileSync(unsignedPath, JSON.stringify(baseManifest));

    // Unsigned manifest succeeds when signature not required, returns null for unknown platform
    assert.equal(
      loadAndVerifyReleaseManifest(unsignedPath, {}, "freebsd-x64", "webmcp-gate"),
      null,
    );
    // Returns null when target sha256 is empty
    assert.equal(
      loadAndVerifyReleaseManifest(unsignedPath, {}, "darwin-arm64", "webmcp-gate"),
      null,
    );
    // Binary name mismatch
    assert.throws(
      () =>
        loadAndVerifyReleaseManifest(unsignedPath, {}, "linux-x64", "wrong-bin"),
      /mismatched expected/,
    );
    // Requiring signature without key/sig fails closed
    assert.throws(
      () =>
        loadAndVerifyReleaseManifest(
          unsignedPath,
          { WEBMCP_GATE_REQUIRE_MANIFEST_SIGNATURE: "1" },
          "linux-x64",
          "webmcp-gate",
        ),
      /requires both releasePublicKeyPem and manifestSignatureBase64/,
    );

    // Non-Ed25519 key (EC P-256) rejected
    const ecPair = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
    const ecPubPem = ecPair.publicKey
      .export({ type: "spki", format: "pem" })
      .toString();
    assert.throws(
      () =>
        loadAndVerifyReleaseManifest(
          unsignedPath,
          {
            WEBMCP_GATE_REQUIRE_MANIFEST_SIGNATURE: "1",
            WEBMCP_GATE_RELEASE_PUBLIC_KEY_PEM: ecPubPem,
          },
          "linux-x64",
          "webmcp-gate",
        ),
      /requires both|must be 'ed25519'/,
    );

    const ecManifestPath = join(tmpDir, "ec-signed.json");
    fs.writeFileSync(
      ecManifestPath,
      JSON.stringify({
        ...baseManifest,
        releasePublicKeyPem: ecPubPem,
        manifestSignatureBase64: Buffer.alloc(64, 1).toString("base64"),
      }),
    );
    assert.throws(
      () =>
        loadAndVerifyReleaseManifest(ecManifestPath, {}, "linux-x64", "webmcp-gate"),
      /must be 'ed25519'/,
    );

    // Wrong signature length (32 bytes instead of 64)
    const edPair = generateKeyPairSync("ed25519");
    const shortSigPath = join(tmpDir, "short-sig.json");
    fs.writeFileSync(
      shortSigPath,
      JSON.stringify({
        ...baseManifest,
        releasePublicKeyPem: edPair.publicKey
          .export({ type: "spki", format: "pem" })
          .toString(),
        manifestSignatureBase64: Buffer.alloc(32, 2).toString("base64"),
      }),
    );
    assert.throws(
      () =>
        loadAndVerifyReleaseManifest(shortSigPath, {}, "linux-x64", "webmcp-gate"),
      /exactly 64 bytes/,
    );

    // Malformed sha256 in target
    const badShaPath = join(tmpDir, "bad-sha.json");
    fs.writeFileSync(
      badShaPath,
      JSON.stringify({
        ...baseManifest,
        targets: {
          "linux-x64": {
            binary: "webmcp-gate",
            sha256: "not-hex",
            sizeBytes: 100,
          },
        },
      }),
    );
    assert.throws(
      () => loadAndVerifyReleaseManifest(badShaPath, {}, "linux-x64", "webmcp-gate"),
      /malformed sha256/,
    );

    // Invalid sizeBytes (<= 0)
    const badSizePath = join(tmpDir, "bad-size.json");
    fs.writeFileSync(
      badSizePath,
      JSON.stringify({
        ...baseManifest,
        targets: {
          "linux-x64": {
            binary: "webmcp-gate",
            sha256: "a".repeat(64),
            sizeBytes: 0,
          },
        },
      }),
    );
    assert.throws(
      () => loadAndVerifyReleaseManifest(badSizePath, {}, "linux-x64", "webmcp-gate"),
      /invalid sizeBytes/,
    );
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("openAndVerifyBinaryDescriptor streams multi-chunk SHA-256 and rejects bad digests, size, and TOCTOU", () => {
  const tmpDir = makeTempDir();
  try {
    // >64 KiB file to exercise multi-chunk streaming loop
    const payload = Buffer.alloc(96 * 1024, 0x5a);
    const binPath = join(tmpDir, "large.bin");
    fs.writeFileSync(binPath, payload);
    const expectedSha = sha256File(binPath);
    const lstat = fs.lstatSync(binPath);

    // Valid descriptor open & verification
    const fd = openAndVerifyBinaryDescriptor(
      binPath,
      lstat,
      expectedSha,
      payload.length,
    );
    assert.equal(typeof fd, "number");
    assert.ok(fd >= 0);
    fs.closeSync(fd);

    // Malformed expected SHA-256
    assert.throws(
      () => openAndVerifyBinaryDescriptor(binPath, lstat, "short", null),
      /Missing or malformed expected 64-hex SHA-256/,
    );

    // Simulated TOCTOU lstat size mismatch
    assert.throws(
      () =>
        openAndVerifyBinaryDescriptor(
          binPath,
          { size: lstat.size - 1, dev: lstat.dev, ino: lstat.ino },
          expectedSha,
          null,
        ),
      /TOCTOU substitution detected/,
    );

    // Expected sizeBytes mismatch
    assert.throws(
      () =>
        openAndVerifyBinaryDescriptor(
          binPath,
          lstat,
          expectedSha,
          payload.length + 1,
        ),
      /Binary size mismatch/,
    );

    // 1-bit SHA-256 mismatch
    const wrongSha = (expectedSha[0] === "0" ? "1" : "0") + expectedSha.slice(1);
    assert.throws(
      () => openAndVerifyBinaryDescriptor(binPath, lstat, wrongSha, null),
      /SHA-256 integrity verification FAILED/,
    );
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("resolveAndVerifyPinnedBinary enforces RT-15 across override and pluginRootDir flows", () => {
  const tmpDir = makeTempDir();
  try {
    // 1. Legacy WEBMCP_GATE_BIN is permanently retired
    assert.throws(
      () => resolveAndVerifyPinnedBinary({ WEBMCP_GATE_BIN: "/bin/sh" }, tmpDir),
      /Legacy unpinned WEBMCP_GATE_BIN is retired/,
    );

    // 2. Override path validations: relative path, '..' traversal, missing SHA-256
    assert.throws(
      () =>
        resolveAndVerifyPinnedBinary(
          {
            WEBMCP_GATE_PINNED_BINARY_PATH: "relative/path",
            WEBMCP_GATE_EXPECTED_SHA256: "a".repeat(64),
          },
          tmpDir,
        ),
      /normalized absolute path/,
    );
    assert.throws(
      () =>
        resolveAndVerifyPinnedBinary(
          {
            WEBMCP_GATE_PINNED_BINARY_PATH: `${tmpDir}/../escape`,
            WEBMCP_GATE_EXPECTED_SHA256: "a".repeat(64),
          },
          tmpDir,
        ),
      /normalized absolute path/,
    );
    const overrideBin = join(tmpDir, "override.bin");
    fs.writeFileSync(overrideBin, Buffer.from("override-payload"));
    const overrideSha = sha256File(overrideBin);
    assert.throws(
      () =>
        resolveAndVerifyPinnedBinary(
          { WEBMCP_GATE_PINNED_BINARY_PATH: overrideBin },
          tmpDir,
        ),
      /requires a mandatory 64-hex WEBMCP_GATE_EXPECTED_SHA256/,
    );

    // Valid override path + SHA-256
    const overrideRes = resolveAndVerifyPinnedBinary(
      {
        WEBMCP_GATE_PINNED_BINARY_PATH: overrideBin,
        WEBMCP_GATE_EXPECTED_SHA256: overrideSha,
      },
      tmpDir,
    );
    assert.equal(overrideRes.status, "verified");
    assert.equal(overrideRes.binPath, resolve(overrideBin));
    fs.closeSync(overrideRes.fd);

    // 3. Default pluginRootDir: missing bin/ dir returns { status: "missing" }
    const pluginRoot = join(tmpDir, "plugin");
    fs.mkdirSync(pluginRoot);
    assert.deepEqual(resolveAndVerifyPinnedBinary({}, pluginRoot), {
      status: "missing",
    });

    // Missing binary inside existing bin/ dir returns { status: "missing" }
    const binDir = join(pluginRoot, "bin");
    fs.mkdirSync(binDir);
    assert.deepEqual(resolveAndVerifyPinnedBinary({}, pluginRoot), {
      status: "missing",
    });

    // Unverified binary without manifest or expected SHA fails closed
    const pinnedBin = join(binDir, BIN_NAME);
    const binBytes = Buffer.from("pinned-binary-content");
    fs.writeFileSync(pinnedBin, binBytes);
    const pinnedSha = sha256File(pinnedBin);

    assert.throws(
      () => resolveAndVerifyPinnedBinary({}, pluginRoot),
      /ENOENT|Refusing to execute unverified binary/,
    );

    // Malformed WEBMCP_GATE_EXPECTED_SHA256 with no manifest fails closed
    assert.throws(
      () =>
        resolveAndVerifyPinnedBinary(
          { WEBMCP_GATE_EXPECTED_SHA256: "bad" },
          pluginRoot,
        ),
      /must be exactly 64 hexadecimal/,
    );

    // Valid binary verified via WEBMCP_GATE_EXPECTED_SHA256 when manifest is absent
    const envOnlyRes = resolveAndVerifyPinnedBinary(
      { WEBMCP_GATE_EXPECTED_SHA256: pinnedSha },
      pluginRoot,
    );
    assert.equal(envOnlyRes.status, "verified");
    fs.closeSync(envOnlyRes.fd);

    // Valid binary verified via signed manifest
    const keyPair = generateKeyPairSync("ed25519");
    const platformKey = `${process.platform}-${process.arch}`;
    const signedManifest = makeSignedManifest(
      {
        [platformKey]: {
          binary: BIN_NAME,
          sha256: pinnedSha,
          sizeBytes: binBytes.length,
        },
      },
      keyPair,
    );
    fs.writeFileSync(
      join(binDir, "webmcp-gate-manifest.json"),
      JSON.stringify(signedManifest, null, 2),
    );

    const manifestRes = resolveAndVerifyPinnedBinary(
      { WEBMCP_GATE_REQUIRE_MANIFEST_SIGNATURE: "1" },
      pluginRoot,
    );
    assert.equal(manifestRes.status, "verified");
    fs.closeSync(manifestRes.fd);

    // Mismatch between WEBMCP_GATE_EXPECTED_SHA256 and signed manifest fails closed
    const otherSha = (pinnedSha[0] === "0" ? "1" : "0") + pinnedSha.slice(1);
    assert.throws(
      () =>
        resolveAndVerifyPinnedBinary(
          { WEBMCP_GATE_EXPECTED_SHA256: otherSha },
          pluginRoot,
        ),
      /mismatched signed webmcp-gate-manifest\.json digest/,
    );
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("handleFallbackJsonRpcLine enforces 1 MiB cap, JSON-RPC validation, and fallback responses", () => {
  // Oversize line (>1 MiB)
  const huge = "x".repeat(MAX_FALLBACK_LINE_BYTES + 1);
  const oversizeResp = JSON.parse(handleFallbackJsonRpcLine(huge));
  assert.equal(oversizeResp.error.code, -32600);

  // Blank line -> null
  assert.equal(handleFallbackJsonRpcLine("   \r\n "), null);

  // Invalid JSON -> -32700
  const parseErr = JSON.parse(handleFallbackJsonRpcLine("{broken"));
  assert.equal(parseErr.error.code, -32700);

  // Non-object JSON (array, null, number) -> -32600
  for (const nonObj of ["[]", "null", "42", '"str"']) {
    const resp = JSON.parse(handleFallbackJsonRpcLine(nonObj));
    assert.equal(resp.error.code, -32600);
  }

  // Notifications -> null
  assert.equal(
    handleFallbackJsonRpcLine(
      JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }),
    ),
    null,
  );
  assert.equal(
    handleFallbackJsonRpcLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "notifications/initialized",
      }),
    ),
    null,
  );

  // initialize with supported protocol version
  const initKnown = JSON.parse(
    handleFallbackJsonRpcLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: 2,
        method: "initialize",
        params: { protocolVersion: "2025-03-26" },
      }),
    ),
  );
  assert.equal(initKnown.id, 2);
  assert.equal(initKnown.result.protocolVersion, "2025-03-26");
  assert.equal(initKnown.result.serverInfo.name, "webmcp-gate");

  // initialize with unknown protocol version falls back to latest supported
  const initUnknown = JSON.parse(
    handleFallbackJsonRpcLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: 3,
        method: "initialize",
        params: { protocolVersion: "1999-01-01" },
      }),
    ),
  );
  assert.equal(initUnknown.result.protocolVersion, "2025-11-25");

  // tools/list returns webmcp_doctor
  const listResp = JSON.parse(
    handleFallbackJsonRpcLine(
      JSON.stringify({ jsonrpc: "2.0", id: 4, method: "tools/list" }),
    ),
  );
  assert.equal(listResp.result.tools.length, 1);
  assert.equal(listResp.result.tools[0].name, "webmcp_doctor");

  // tools/call returns binary_setup_required error payload
  const callResp = JSON.parse(
    handleFallbackJsonRpcLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: 5,
        method: "tools/call",
        params: { name: "webmcp_doctor" },
      }),
    ),
  );
  assert.equal(callResp.result.isError, true);
  assert.match(callResp.result.content[0].text, /binary_setup_required/);
});

test("subprocess main() rejects WEBMCP_GATE_BIN, verifies+spawns pinned binary, and runs fallback MCP stdio", () => {
  // 1. Legacy WEBMCP_GATE_BIN rejected by main() with exit code 1
  const rejected = spawnSync(process.execPath, [LAUNCHER_SCRIPT, "doctor"], {
    env: { ...process.env, WEBMCP_GATE_BIN: "/usr/bin/env" },
    encoding: "utf8",
  });
  assert.equal(rejected.status, 1);
  assert.match(rejected.stderr, /security gate rejected binary launch/);

  // 2. Verified pinned binary launch using a 0o700-owned copy of process.execPath + its real SHA-256
  // (Hosted CI runners such as ubuntu-latest install Node under 0o777 /opt/hostedtoolcache dirs,
  // which the launcher's RT-15 ancestor-permission guard rightly rejects.)
  const nodeTmpDir = makeTempDir("webmcp-launcher-node-");
  try {
    if (process.platform !== "win32") {
      fs.chmodSync(nodeTmpDir, 0o700);
    }
    const copiedNode = join(
      nodeTmpDir,
      process.platform === "win32" ? "node.exe" : "node",
    );
    fs.copyFileSync(process.execPath, copiedNode);
    if (process.platform !== "win32") {
      fs.chmodSync(copiedNode, 0o755);
    }
    const nodeSha = sha256File(copiedNode);
    const spawned = spawnSync(process.execPath, [LAUNCHER_SCRIPT, "--version"], {
      env: {
        ...process.env,
        WEBMCP_GATE_PINNED_BINARY_PATH: copiedNode,
        WEBMCP_GATE_EXPECTED_SHA256: nodeSha,
      },
      encoding: "utf8",
    });
    assert.equal(spawned.status, 0, `expected exit 0, stderr=${spawned.stderr}`);
    assert.equal(spawned.stdout.trim(), process.version);
  } finally {
    fs.rmSync(nodeTmpDir, { recursive: true, force: true });
  }

  // 3. Fallback MCP stdio & missing-binary doctor exit when plugin/bin binary is absent
  if (!fs.existsSync(DEFAULT_PINNED_BIN)) {
    const missingDoc = spawnSync(process.execPath, [LAUNCHER_SCRIPT, "doctor"], {
      env: { ...process.env },
      encoding: "utf8",
    });
    assert.equal(missingDoc.status, 1);
    assert.match(missingDoc.stderr, /pinned binary not found/);

    // Exercise runFallbackMcp(): valid request, oversize line (>1 MiB), and trailing line without \n
    const req1 = JSON.stringify({ jsonrpc: "2.0", id: 10, method: "tools/list" });
    const oversize = "a".repeat(MAX_FALLBACK_LINE_BYTES + 16);
    const trailing = JSON.stringify({
      jsonrpc: "2.0",
      id: 11,
      method: "initialize",
      params: { protocolVersion: "2025-11-25" },
    });
    const fallbackRun = spawnSync(process.execPath, [LAUNCHER_SCRIPT, "mcp"], {
      env: { ...process.env },
      input: `${req1}\n${oversize}\n${trailing}`,
      encoding: "utf8",
    });
    assert.equal(fallbackRun.status, 0, `fallback stderr=${fallbackRun.stderr}`);
    const outLines = fallbackRun.stdout
      .trim()
      .split("\n")
      .map((l) => JSON.parse(l));
    assert.equal(outLines.length, 3);
    assert.equal(outLines[0].id, 10);
    assert.equal(outLines[1].error.code, -32600);
    assert.equal(outLines[2].id, 11);
  }
});

test("PINNED_RELEASE_PUBLIC_KEY_PEM parses as Ed25519 SPKI and rejects mismatched releasePublicKeyPem (RT2-16)", () => {
  const pub = createPublicKey(PINNED_RELEASE_PUBLIC_KEY_PEM);
  assert.equal(pub.asymmetricKeyType, "ed25519");
  const exported = pub.export({ type: "spki", format: "pem" }).toString().trim();
  assert.equal(exported, PINNED_RELEASE_PUBLIC_KEY_PEM);

  const tmpDir = makeTempDir("webmcp-rt216-");
  try {
    const rogueKp = generateKeyPairSync("ed25519");
    const rogueManifest = makeSignedManifest(
      {
        "linux-x64": {
          binary: "webmcp-gate",
          sha256: "a".repeat(64),
          sizeBytes: 1234,
        },
      },
      rogueKp,
    );
    const mPath = join(tmpDir, "rogue-manifest.json");
    fs.writeFileSync(mPath, JSON.stringify(rogueManifest, null, 2));
    assert.throws(
      () =>
        loadAndVerifyReleaseManifest(mPath, {
          WEBMCP_GATE_RELEASE_PUBLIC_KEY_PEM: PINNED_RELEASE_PUBLIC_KEY_PEM,
        }),
      /does not match pinned WEBMCP_GATE_RELEASE_PUBLIC_KEY_PEM trust anchor/,
    );
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
