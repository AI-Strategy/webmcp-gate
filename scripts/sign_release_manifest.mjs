#!/usr/bin/env node
/**
 * Ed25519 Release Manifest Signer & Verifier for `webmcp-gate` (`RT-15`).
 *
 * Pure Node.js (`node:crypto`, zero npm dependencies).
 *
 * Uses the exact RFC 8785 lexicographical canonicalization preimage verified by
 * `plugin/scripts/webmcp-gate-launcher.mjs` (`canonicalizeManifestPayload` /
 * `loadAndVerifyReleaseManifest`):
 *   `{ hashAlgorithm, packageVersion, schemaVersion, signatureAlgorithm, targets }`
 *
 * Usage:
 *   # Sign a manifest using env `WEBMCP_GATE_RELEASE_SIGNING_KEY_PEM`
 *   node scripts/sign_release_manifest.mjs --manifest release-assets/webmcp-gate-manifest.json
 *
 *   # Sign a manifest using an external private key PEM file (outside git!)
 *   node scripts/sign_release_manifest.mjs --manifest <path> --private-key <path> [--out-sig <path>]
 *
 *   # Verify a signed manifest (embedded or detached `.sig`)
 *   node scripts/sign_release_manifest.mjs --manifest <path> --verify-only [--public-key <path>] [--sig <path>]
 */

import fs from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import {
  createPrivateKey,
  createPublicKey,
  sign as ed25519Sign,
  verify as ed25519Verify,
} from "node:crypto";

const EXPECTED_SCHEMA_VERSION = "webmcp-gate.binary-manifest.v1";

/**
 * Deterministic RFC 8785-style lexicographical JSON serializer matching
 * `canonicalizeManifestPayload` in `plugin/scripts/webmcp-gate-launcher.mjs`.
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

function validateManifestSchema(manifest, manifestPath) {
  if (
    typeof manifest !== "object" ||
    manifest === null ||
    Array.isArray(manifest) ||
    manifest.schemaVersion !== EXPECTED_SCHEMA_VERSION ||
    manifest.hashAlgorithm !== "sha256" ||
    manifest.signatureAlgorithm !== "ed25519" ||
    typeof manifest.packageVersion !== "string" ||
    manifest.packageVersion.trim().length === 0 ||
    typeof manifest.targets !== "object" ||
    manifest.targets === null ||
    Array.isArray(manifest.targets)
  ) {
    throw new Error(`Malformed release manifest schema in '${manifestPath}'`);
  }
}

/**
 * Signs `manifestPath` with an Ed25519 private key PEM, writes `releasePublicKeyPem` +
 * `manifestSignatureBase64` back into the manifest JSON plus a detached `<manifest>.sig`,
 * and round-trip verifies the signature before returning.
 */
export function signReleaseManifest({
  manifestPath,
  privateKeyPem,
  outSigPath = `${manifestPath}.sig`,
}) {
  if (!manifestPath) {
    throw new Error("Missing required --manifest path");
  }
  const pem = String(privateKeyPem || "").trim();
  if (!pem) {
    throw new Error(
      "Missing Ed25519 private key PEM (set WEBMCP_GATE_RELEASE_SIGNING_KEY_PEM or pass --private-key <path>)",
    );
  }

  const privKey = createPrivateKey(pem);
  if (privKey.asymmetricKeyType !== "ed25519") {
    throw new Error(
      `Release signing key must be 'ed25519', got '${privKey.asymmetricKeyType}'`,
    );
  }
  const pubKey = createPublicKey(privKey);
  const pubKeyPem = pubKey.export({ type: "spki", format: "pem" }).toString().trim();

  const rawJson = fs.readFileSync(manifestPath, "utf8");
  const manifest = JSON.parse(rawJson);
  validateManifestSchema(manifest, manifestPath);

  const canonicalPayload = canonicalizeManifestPayload(manifest);
  const payloadBytes = Buffer.from(canonicalPayload, "utf8");
  const sigBytes = ed25519Sign(null, payloadBytes, privKey);
  if (sigBytes.length !== 64) {
    throw new Error(`Unexpected Ed25519 signature length: ${sigBytes.length}`);
  }
  const sigBase64 = sigBytes.toString("base64");

  // Round-trip verify before writing to disk
  const verified = ed25519Verify(null, payloadBytes, pubKey, sigBytes);
  if (!verified) {
    throw new Error("Ed25519 self-verification failed before writing signed manifest");
  }

  manifest.releasePublicKeyPem = pubKeyPem;
  manifest.manifestSignatureBase64 = sigBase64;

  fs.writeFileSync(manifestPath, JSON.stringify(manifest, null, 2) + "\n", "utf8");
  fs.writeFileSync(outSigPath, sigBase64 + "\n", "utf8");

  // Re-read and verify persisted artifacts
  verifyReleaseManifest({ manifestPath, sigPath: outSigPath, publicKeyPem: pubKeyPem });

  return {
    manifestPath,
    outSigPath,
    packageVersion: manifest.packageVersion,
    releasePublicKeyPem: pubKeyPem,
    manifestSignatureBase64: sigBase64,
    canonicalPayloadBytes: payloadBytes.length,
  };
}

/**
 * Verifies a signed `webmcp-gate-manifest.json` (and optional detached `.sig` parity).
 */
export function verifyReleaseManifest({
  manifestPath,
  publicKeyPem = "",
  sigPath = `${manifestPath}.sig`,
}) {
  if (!manifestPath) {
    throw new Error("Missing required --manifest path");
  }
  const rawJson = fs.readFileSync(manifestPath, "utf8");
  const manifest = JSON.parse(rawJson);
  validateManifestSchema(manifest, manifestPath);

  const effectivePubKeyPem = String(
    publicKeyPem || manifest.releasePublicKeyPem || "",
  ).trim();
  if (!effectivePubKeyPem) {
    throw new Error(
      "Missing releasePublicKeyPem in manifest (and no --public-key provided)",
    );
  }
  const pubKey = createPublicKey(effectivePubKeyPem);
  if (pubKey.asymmetricKeyType !== "ed25519") {
    throw new Error(
      `Manifest verifying key must be 'ed25519', got '${pubKey.asymmetricKeyType}'`,
    );
  }

  let embeddedSig = String(manifest.manifestSignatureBase64 || "").trim();
  let detachedSig = "";
  if (sigPath && fs.existsSync(sigPath)) {
    detachedSig = fs.readFileSync(sigPath, "utf8").trim();
  }
  if (embeddedSig && detachedSig && embeddedSig !== detachedSig) {
    throw new Error(
      `Signature mismatch between embedded manifestSignatureBase64 and detached '${sigPath}'`,
    );
  }
  const effectiveSigB64 = embeddedSig || detachedSig;
  if (!effectiveSigB64) {
    throw new Error(
      "No Ed25519 signature found in manifestSignatureBase64 or detached .sig file",
    );
  }

  const sigBytes = Buffer.from(effectiveSigB64, "base64");
  if (sigBytes.length !== 64) {
    throw new Error(
      `Ed25519 signature must decode to 64 bytes, got ${sigBytes.length}`,
    );
  }

  const canonicalPayload = canonicalizeManifestPayload(manifest);
  const payloadBytes = Buffer.from(canonicalPayload, "utf8");
  const ok = ed25519Verify(null, payloadBytes, pubKey, sigBytes);
  if (!ok) {
    throw new Error(
      `Ed25519 signature verification FAILED for '${manifestPath}'`,
    );
  }

  return {
    verified: true,
    manifestPath,
    packageVersion: manifest.packageVersion,
    signatureAlgorithm: manifest.signatureAlgorithm,
  };
}

function parseCliArgs(argv) {
  const opts = {
    manifestPath: "",
    privateKeyPath: "",
    publicKeyPath: "",
    outSigPath: "",
    verifyOnly: false,
    help: false,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--help" || arg === "-h") {
      opts.help = true;
    } else if (arg === "--verify-only") {
      opts.verifyOnly = true;
    } else if (arg === "--manifest" && argv[i + 1]) {
      opts.manifestPath = argv[++i];
    } else if (arg === "--private-key" && argv[i + 1]) {
      opts.privateKeyPath = argv[++i];
    } else if (arg === "--public-key" && argv[i + 1]) {
      opts.publicKeyPath = argv[++i];
    } else if ((arg === "--out-sig" || arg === "--sig") && argv[i + 1]) {
      opts.outSigPath = argv[++i];
    } else {
      throw new Error(`Unknown or incomplete argument: '${arg}'`);
    }
  }
  return opts;
}

function main() {
  const opts = parseCliArgs(process.argv.slice(2));
  if (opts.help || !opts.manifestPath) {
    console.log(
      "Usage:\n" +
        "  node scripts/sign_release_manifest.mjs --manifest <path> [--private-key <path>] [--out-sig <path>]\n" +
        "  node scripts/sign_release_manifest.mjs --manifest <path> --verify-only [--public-key <path>] [--sig <path>]",
    );
    process.exit(opts.help ? 0 : 2);
  }

  const manifestPath = resolve(opts.manifestPath);
  const sigPath = opts.outSigPath ? resolve(opts.outSigPath) : `${manifestPath}.sig`;

  if (opts.verifyOnly) {
    const pubPem = opts.publicKeyPath
      ? fs.readFileSync(resolve(opts.publicKeyPath), "utf8")
      : String(process.env.WEBMCP_GATE_RELEASE_PUBLIC_KEY_PEM || "");
    const res = verifyReleaseManifest({
      manifestPath,
      publicKeyPem: pubPem,
      sigPath,
    });
    console.log(JSON.stringify(res, null, 2));
    return;
  }

  const privPem = opts.privateKeyPath
    ? fs.readFileSync(resolve(opts.privateKeyPath), "utf8")
    : String(process.env.WEBMCP_GATE_RELEASE_SIGNING_KEY_PEM || "");
  const res = signReleaseManifest({
    manifestPath,
    privateKeyPem: privPem,
    outSigPath: sigPath,
  });
  console.log(
    JSON.stringify(
      {
        signed: true,
        manifestPath: res.manifestPath,
        outSigPath: res.outSigPath,
        packageVersion: res.packageVersion,
        canonicalPayloadBytes: res.canonicalPayloadBytes,
      },
      null,
      2,
    ),
  );
}

const isDirectEntry =
  process.argv[1] && resolve(fileURLToPath(import.meta.url)) === resolve(process.argv[1]);

if (isDirectEntry) {
  try {
    main();
  } catch (err) {
    console.error(`[sign_release_manifest] ERROR: ${err instanceof Error ? err.message : String(err)}`);
    process.exit(1);
  }
}
