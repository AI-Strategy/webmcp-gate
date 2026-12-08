#!/usr/bin/env node
/**
 * Self-contained verification test for `scripts/sign_release_manifest.mjs` and
 * `plugin/scripts/webmcp-gate-launcher.mjs` (`RT-15` Ed25519 manifest signing).
 *
 * Uses an ephemeral in-memory Ed25519 keypair and temporary directory in `os.tmpdir()`.
 * Zero keys or temporary files are written into the repository.
 */

import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import {
  canonicalizeManifestPayload as signerCanonicalize,
  verifyReleaseManifest,
} from "./sign_release_manifest.mjs";
import {
  canonicalizeManifestPayload as launcherCanonicalize,
  loadAndVerifyReleaseManifest,
} from "../plugin/scripts/webmcp-gate-launcher.mjs";

const __dirname = dirname(fileURLToPath(import.meta.url));
const SIGNER_SCRIPT = resolve(__dirname, "sign_release_manifest.mjs");

function runTest() {
  const tmpDir = fs.mkdtempSync(join(os.tmpdir(), "webmcp-sign-test-"));
  try {
    const manifestPath = join(tmpDir, "webmcp-gate-manifest.json");
    const sigPath = `${manifestPath}.sig`;

    const sampleManifest = {
      schemaVersion: "webmcp-gate.binary-manifest.v1",
      packageVersion: "0.5.0",
      hashAlgorithm: "sha256",
      signatureAlgorithm: "ed25519",
      releasePublicKeyPem: "",
      manifestSignatureBase64: "",
      targets: {
        "win32-x64": {
          binary: "webmcp-gate.exe",
          sha256: "a".repeat(64),
          sizeBytes: 4194304,
        },
        "linux-x64": {
          binary: "webmcp-gate",
          sha256: "b".repeat(64),
          sizeBytes: 3932160,
        },
      },
    };

    // 1. Canonical preimage byte-for-byte parity between signer and RT-15 launcher
    const signerPreimage = signerCanonicalize(sampleManifest);
    const launcherPreimage = launcherCanonicalize(sampleManifest);
    assert.equal(
      signerPreimage,
      launcherPreimage,
      "canonicalizeManifestPayload must match webmcp-gate-launcher.mjs byte-for-byte",
    );

    fs.writeFileSync(manifestPath, JSON.stringify(sampleManifest, null, 2) + "\n", "utf8");

    // 2. Generate ephemeral in-memory Ed25519 keypair (never persisted to repo)
    const { privateKey, publicKey } = generateKeyPairSync("ed25519");
    const privPem = privateKey.export({ type: "pkcs8", format: "pem" }).toString();
    const pubPem = publicKey.export({ type: "spki", format: "pem" }).toString().trim();

    // 3. Sign via CLI using WEBMCP_GATE_RELEASE_SIGNING_KEY_PEM
    const signRun = spawnSync(
      process.execPath,
      [SIGNER_SCRIPT, "--manifest", manifestPath],
      {
        env: { ...process.env, WEBMCP_GATE_RELEASE_SIGNING_KEY_PEM: privPem },
        encoding: "utf8",
      },
    );
    assert.equal(
      signRun.status,
      0,
      `sign_release_manifest.mjs sign failed: ${signRun.stderr || signRun.stdout}`,
    );
    assert.ok(fs.existsSync(sigPath), "expected detached .sig file to be written");

    const signedManifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
    assert.equal(signedManifest.releasePublicKeyPem.trim(), pubPem);
    assert.equal(
      Buffer.from(signedManifest.manifestSignatureBase64, "base64").length,
      64,
      "Ed25519 signature must be 64 bytes",
    );
    assert.equal(
      fs.readFileSync(sigPath, "utf8").trim(),
      signedManifest.manifestSignatureBase64,
      "detached .sig must match embedded manifestSignatureBase64",
    );

    // 4. Verify via CLI --verify-only
    const verifyRun = spawnSync(
      process.execPath,
      [SIGNER_SCRIPT, "--manifest", manifestPath, "--verify-only"],
      { encoding: "utf8" },
    );
    assert.equal(
      verifyRun.status,
      0,
      `sign_release_manifest.mjs --verify-only failed: ${verifyRun.stderr || verifyRun.stdout}`,
    );

    // 5. Verify directly through real plugin/scripts/webmcp-gate-launcher.mjs loadAndVerifyReleaseManifest
    const verifiedWin = loadAndVerifyReleaseManifest(
      manifestPath,
      {
        WEBMCP_GATE_REQUIRE_MANIFEST_SIGNATURE: "1",
        WEBMCP_GATE_RELEASE_PUBLIC_KEY_PEM: pubPem,
      },
      "win32-x64",
      "webmcp-gate.exe",
    );
    assert.ok(verifiedWin, "launcher must return verified win32-x64 target entry");
    assert.equal(verifiedWin.sha256Hex, "a".repeat(64));
    assert.equal(verifiedWin.sizeBytes, 4194304);

    // 6. Verify detached .sig fallback in launcher when embedded signature is cleared
    const detachedOnlyManifestPath = join(tmpDir, "detached-only-manifest.json");
    const detachedOnly = { ...signedManifest, manifestSignatureBase64: "" };
    fs.writeFileSync(
      detachedOnlyManifestPath,
      JSON.stringify(detachedOnly, null, 2) + "\n",
      "utf8",
    );
    fs.writeFileSync(
      `${detachedOnlyManifestPath}.sig`,
      signedManifest.manifestSignatureBase64 + "\n",
      "utf8",
    );
    const verifiedDetached = loadAndVerifyReleaseManifest(
      detachedOnlyManifestPath,
      {
        WEBMCP_GATE_REQUIRE_MANIFEST_SIGNATURE: "1",
        WEBMCP_GATE_RELEASE_PUBLIC_KEY_PEM: pubPem,
      },
      "linux-x64",
      "webmcp-gate",
    );
    assert.ok(verifiedDetached, "launcher must verify detached .sig fallback");
    assert.equal(verifiedDetached.sha256Hex, "b".repeat(64));

    // 7. Negative-path tamper detection: 1-char sha256 flip MUST fail both verifier and launcher
    const tampered = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
    tampered.targets["win32-x64"].sha256 = "f" + "a".repeat(63);
    fs.writeFileSync(manifestPath, JSON.stringify(tampered, null, 2) + "\n", "utf8");

    assert.throws(
      () => verifyReleaseManifest({ manifestPath, sigPath }),
      /FAILED/,
      "verifyReleaseManifest must fail closed on tampered manifest",
    );
    assert.throws(
      () =>
        loadAndVerifyReleaseManifest(
          manifestPath,
          { WEBMCP_GATE_REQUIRE_MANIFEST_SIGNATURE: "1" },
          "win32-x64",
          "webmcp-gate.exe",
        ),
      /FAILED/,
      "launcher loadAndVerifyReleaseManifest must fail closed on tampered manifest",
    );

    const tamperCli = spawnSync(
      process.execPath,
      [SIGNER_SCRIPT, "--manifest", manifestPath, "--verify-only"],
      { encoding: "utf8" },
    );
    assert.notEqual(
      tamperCli.status,
      0,
      "CLI --verify-only must exit non-zero on tampered manifest",
    );

    console.log(
      "[test_sign_release_manifest] PASS: canonical preimage parity, Ed25519 sign + --verify-only, launcher embedded & detached .sig verification, and 1-bit tamper rejection all verified.",
    );
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

runTest();
