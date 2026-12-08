#!/usr/bin/env node
// Cross-platform zero-dependency launcher for the WebMCP Gate Antigravity Plugin.

import { spawn, spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { createInterface } from "node:readline";
import { fileURLToPath } from "node:url";

const IS_WINDOWS = process.platform === "win32";
const BIN_NAME = IS_WINDOWS ? "webmcp-gate.exe" : "webmcp-gate";
const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);
const PLUGIN_ROOT_DIR = resolve(__dirname, "..");

function candidateBinaryPaths() {
  const home = homedir();
  const candidates = [];
  if (process.env.WEBMCP_GATE_BIN) {
    candidates.push(process.env.WEBMCP_GATE_BIN);
  }
  if (IS_WINDOWS) {
    const localAppData =
      process.env.LOCALAPPDATA || join(home, "AppData", "Local");
    candidates.push(join(localAppData, "WebMcpGate", "bin", BIN_NAME));
  } else {
    candidates.push(join(home, ".local", "bin", BIN_NAME));
  }
  candidates.push(
    join(PLUGIN_ROOT_DIR, "bin", BIN_NAME),
    join(PLUGIN_ROOT_DIR, "target", "release", BIN_NAME),
    join(PLUGIN_ROOT_DIR, "..", "target", "release", BIN_NAME),
    join(home, ".cargo", "bin", BIN_NAME),
    BIN_NAME,
  );
  return candidates;
}

function findBinary() {
  for (const candidate of candidateBinaryPaths()) {
    if (candidate.includes("\\") || candidate.includes("/")) {
      if (!existsSync(candidate)) continue;
    }
    const probe = spawnSync(candidate, ["--help"], {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
      timeout: 3000,
      windowsHide: true,
    });
    if (probe.status === 0 && (probe.stdout || "").includes("Usage: webmcp-gate")) {
      return candidate;
    }
  }
  return null;
}

const SUPPORTED_FALLBACK_VERSIONS = [
  "2025-11-25",
  "2025-06-18",
  "2025-03-26",
  "2024-11-05",
];

function runFallbackMcp() {
  const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });
  rl.on("line", (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    let req;
    try {
      req = JSON.parse(trimmed);
    } catch {
      return;
    }
    if (req.id === undefined || req.method === "notifications/initialized") return;
    let result;
    if (req.method === "initialize") {
      const requested = req.params?.protocolVersion;
      const protocolVersion = SUPPORTED_FALLBACK_VERSIONS.includes(requested)
        ? requested
        : SUPPORTED_FALLBACK_VERSIONS[0];
      result = {
        protocolVersion,
        capabilities: { tools: {} },
        serverInfo: { name: "webmcp-gate", version: "0.3.0-fallback" },
      };
    } else if (req.method === "tools/list") {
      result = {
        tools: [
          {
            name: "webmcp_doctor",
            description: "Report webmcp-gate binary setup instructions.",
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
                "cargo install --path . --locked  # or: cargo build --release and place webmcp-gate on PATH or in WEBMCP_GATE_BIN",
            }),
          },
        ],
        isError: true,
      };
    }
    process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: req.id, result }) + "\n");
  });
}

const subcommand = process.argv[2] || "mcp";
const bin = findBinary();
if (!bin) {
  if (subcommand === "mcp") {
    runFallbackMcp();
  } else {
    process.stderr.write(
      "webmcp-gate binary not found; install via 'cargo build --release' or set WEBMCP_GATE_BIN.\n",
    );
    process.exit(1);
  }
} else {
  const child = spawn(bin, process.argv.slice(2), {
    stdio: "inherit",
    windowsHide: true,
  });
  child.on("exit", (code) => process.exit(code ?? 0));
}
