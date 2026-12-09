#!/usr/bin/env python3
"""
Zero-Axiom, `.olean` Environment & Forbidden-Token Formal Verification Gate (`webmcp-gate v0.5.1`).

Enforces four hard CI invariants across `proofs/**/*.lean` using Python 3 stdlib only (`RT2-39`):
  1. Lexical source audit (ignoring `--` line comments, nested `/- ... -/` block comments,
     standard `"..."` strings, Lean 4 raw strings `r#*"..."#*`, and char literals): fails (exit 1)
     if any `sorry`, `sorryAx`, `admit`, `axiom`, `partial`, `unsafe`, `native_decide`, `extern`,
     `implemented_by`, `csimp`, `opaque`, `elab`, `macro`, `syntax`, or `run_cmd` token appears.
  2. Compiled `.olean` `Lean.Environment` constant-table audit via `lake env lean --stdin`:
     inspects EVERY constant (public AND `private`, `theorem`, `lemma`, `def`, and `OracleMain`
     executable entrypoints) in `WebMcpKernel*` and `ArbiterInvariants*`, failing (exit 1) on any:
       - `ConstantInfo.axiomInfo` (custom axiom)
       - `ConstantInfo.opaqueInfo` (opaque declaration)
       - `isUnsafe = true` (`unsafe` declaration)
       - `@[extern]` (`Lean.isExtern`)
       - `@[implemented_by]` (`Lean.Compiler.getImplementedBy?`)
       - `@[csimp]` (`Lean.Compiler.CSimp.ext`)
       - transitive dependency on `sorryAx` or any axiom outside `{propext, Quot.sound, Classical.choice}`
         via `Lean.CollectAxioms.collect`.
  3. Kernel `#print axioms` cross-check across every exported theorem/lemma discovered in `proofs/`.
  4. Theorem & constant inventory report: prints theorem count per `.lean` file, total theorem count,
     and `.olean` audited constant/theorem/def counts, exiting 0 on a clean pass.
"""

from __future__ import annotations

import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
from typing import NamedTuple


ALLOWED_AXIOMS: frozenset[str] = frozenset({
    "propext",
    "Quot.sound",
    "Classical.choice",
})

BANNED_TOKEN_PATTERN = re.compile(
    r"\b(sorry|sorryAx|admit|axiom|partial|unsafe|native_decide|"
    r"extern|implemented_by|csimp|opaque|elab|macro|syntax|run_cmd)\b"
)

THEOREM_DECL_PATTERN = re.compile(
    r"(?:@\s*\[[^\]]*\]\s*)*"
    r"(?P<mods>(?:(?:protected|private|noncomputable|scoped|local|nonrec)\s+)*)"
    r"\b(?P<kind>theorem|lemma)\s+"
    r"(?P<name>«[^»]+»|[A-Za-z_][A-Za-z0-9_'?.]*)"
)

SCOPE_TOKEN_PATTERN = re.compile(
    r"^\s*(?P<kw>namespace|section|mutual|end)(?:\s+(?P<name>[A-Za-z_«][A-Za-z0-9_'»?.]*))?\b"
)

PRINT_NO_AXIOMS_RE = re.compile(
    r"^'(?P<name>.+)' does not depend on any axioms\s*$"
)
PRINT_AXIOMS_LIST_RE = re.compile(
    r"^'(?P<name>.+)' depends on axioms:\s*\[(?P<axioms>[^\]]*)\]\s*$"
)


class TheoremRecord(NamedTuple):
    module: str
    full_name: str
    rel_path: str
    line: int
    is_private: bool


def strip_lean_comments_and_strings(source: str) -> str:
    """
    Replace Lean 4 comments (`-- ...` and nested `/- ... -/`), standard string literals (`"..."`),
    Lean 4 raw string literals (`r#*"..."#*`, where backslashes do NOT escape quotes), and
    character literals with spaces while preserving newlines so line numbers remain exact (`RT2-39`).
    """
    out: list[str] = []
    i = 0
    n = len(source)
    block_depth = 0

    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""

        if block_depth > 0:
            if ch == "/" and nxt == "-":
                block_depth += 1
                out.append("  ")
                i += 2
            elif ch == "-" and nxt == "/":
                block_depth -= 1
                out.append("  ")
                i += 2
            elif ch == "\n":
                out.append("\n")
                i += 1
            else:
                out.append(" ")
                i += 1
            continue

        # Not inside a block comment.
        if ch == "/" and nxt == "-":
            block_depth = 1
            out.append("  ")
            i += 2
            continue

        if ch == "-" and nxt == "-":
            while i < n and source[i] != "\n":
                out.append(" ")
                i += 1
            continue

        # Lean 4 raw string literal: r#*"..."#* (must not be preceded by an identifier character).
        if ch == "r" and (i == 0 or not (source[i - 1].isalnum() or source[i - 1] in {"_", "'"})):
            j = i + 1
            while j < n and source[j] == "#":
                j += 1
            if j < n and source[j] == '"':
                hashes = j - (i + 1)
                close_delim = '"' + ("#" * hashes)
                out.append(" " * (j - i + 1))
                i = j + 1
                while i < n:
                    if source.startswith(close_delim, i):
                        out.append(" " * len(close_delim))
                        i += len(close_delim)
                        break
                    if source[i] == "\n":
                        out.append("\n")
                    else:
                        out.append(" ")
                    i += 1
                continue

        if ch == '"':
            out.append('"')
            i += 1
            while i < n:
                c = source[i]
                if c == "\\" and i + 1 < n:
                    out.append("  ")
                    i += 2
                elif c == '"':
                    out.append('"')
                    i += 1
                    break
                elif c == "\n":
                    out.append("\n")
                    i += 1
                else:
                    out.append(" ")
                    i += 1
            continue

        # Lean character literal `'x'` or `'\n'` (distinguished from prime suffix `x'`).
        if ch == "'" and (i == 0 or not (source[i - 1].isalnum() or source[i - 1] == "_")):
            if i + 2 < n and source[i + 1] != "\\" and source[i + 2] == "'":
                out.append("' '")
                i += 3
                continue
            if i + 3 < n and source[i + 1] == "\\" and source[i + 3] == "'":
                out.append("'  '")
                i += 4
                continue

        out.append(ch)
        i += 1

    return "".join(out)


def discover_lean_files(proofs_dir: Path) -> list[Path]:
    files: list[Path] = []
    for path in sorted(proofs_dir.rglob("*.lean")):
        rel = path.relative_to(proofs_dir)
        if any(part in {".lake", "build"} for part in rel.parts):
            continue
        files.append(path)
    return files


def scan_banned_tokens(rel_path: str, stripped: str) -> list[str]:
    violations: list[str] = []
    for idx, line in enumerate(stripped.splitlines(), start=1):
        for match in BANNED_TOKEN_PATTERN.finditer(line):
            token = match.group(1)
            col = match.start(1) + 1
            violations.append(f"{rel_path}:{idx}:{col}: forbidden token `{token}`")
    return violations


def extract_theorems(
    proofs_dir: Path, path: Path, stripped: str
) -> list[TheoremRecord]:
    rel = path.relative_to(proofs_dir)
    rel_posix = rel.as_posix()
    if rel_posix == "lakefile.lean":
        return []

    module_name = ".".join(rel.with_suffix("").parts)
    # Scope stack entries: (kind, list_of_namespace_segments)
    scopes: list[tuple[str, list[str]]] = []

    def current_namespace() -> str:
        segs: list[str] = []
        for kind, parts in scopes:
            if kind == "namespace":
                segs.extend(parts)
        return ".".join(segs)

    lines = stripped.splitlines()
    ns_by_line: list[str] = []
    for line in lines:
        ns_by_line.append(current_namespace())
        m = SCOPE_TOKEN_PATTERN.match(line)
        if not m:
            continue
        kw = m.group("kw")
        raw_name = m.group("name") or ""
        if kw == "namespace":
            parts = [p for p in raw_name.split(".") if p]
            scopes.append(("namespace", parts))
        elif kw == "section":
            parts = [raw_name] if raw_name else []
            scopes.append(("section", parts))
        elif kw == "mutual":
            scopes.append(("mutual", []))
        elif kw == "end":
            if not raw_name:
                if scopes:
                    scopes.pop()
            else:
                target_parts = [p for p in raw_name.split(".") if p]
                while target_parts and scopes:
                    top_kind, top_parts = scopes[-1]
                    if top_kind == "section" and len(target_parts) == 1 and top_parts == target_parts:
                        scopes.pop()
                        break
                    if top_kind == "namespace":
                        if top_parts == target_parts:
                            scopes.pop()
                            break
                        if len(top_parts) < len(target_parts) and target_parts[-len(top_parts):] == top_parts:
                            target_parts = target_parts[:-len(top_parts)]
                            scopes.pop()
                            continue
                    scopes.pop()
                    break

    line_starts: list[int] = [0]
    for ch_idx, ch in enumerate(stripped):
        if ch == "\n":
            line_starts.append(ch_idx + 1)

    def offset_to_line(offset: int) -> int:
        lo, hi = 0, len(line_starts) - 1
        while lo <= hi:
            mid = (lo + hi) // 2
            if line_starts[mid] <= offset:
                lo = mid + 1
            else:
                hi = mid - 1
        return hi + 1

    records: list[TheoremRecord] = []
    for match in THEOREM_DECL_PATTERN.finditer(stripped):
        mods = match.group("mods") or ""
        raw_thm_name = match.group("name")
        line_no = offset_to_line(match.start("kind"))
        ns = ns_by_line[line_no - 1] if 1 <= line_no <= len(ns_by_line) else ""
        full_name = f"{ns}.{raw_thm_name}" if ns else raw_thm_name
        is_private = "private" in mods.split()
        records.append(
            TheoremRecord(
                module=module_name,
                full_name=full_name,
                rel_path=rel_posix,
                line=line_no,
                is_private=is_private,
            )
        )
    return records


def build_toolchain_env() -> tuple[dict[str, str], str, str]:
    env = os.environ.copy()
    exe_suffix = ".exe" if os.name == "nt" else ""

    candidate_bins: list[Path] = []
    elan_home = env.get("ELAN_HOME")
    if elan_home:
        candidate_bins.append(Path(elan_home) / "bin")
    else:
        home_elan = Path.home() / ".elan" / "bin"
        if home_elan.exists():
            candidate_bins.append(home_elan)

    path_entries = [str(p) for p in candidate_bins if p.exists()]
    if path_entries:
        env["PATH"] = os.pathsep.join(path_entries + [env.get("PATH", "")])

    lean_bin: str | None = None
    lake_bin: str | None = None
    if elan_home:
        cand_lean = Path(elan_home) / "bin" / f"lean{exe_suffix}"
        cand_lake = Path(elan_home) / "bin" / f"lake{exe_suffix}"
        if cand_lean.exists():
            lean_bin = str(cand_lean)
        if cand_lake.exists():
            lake_bin = str(cand_lake)

    if not lean_bin:
        lean_bin = shutil.which("lean", path=env.get("PATH"))
    if not lake_bin:
        lake_bin = shutil.which("lake", path=env.get("PATH"))
    if not lean_bin:
        for b in candidate_bins:
            cand = b / f"lean{exe_suffix}"
            if cand.exists():
                lean_bin = str(cand)
                break
    if not lake_bin:
        for b in candidate_bins:
            cand = b / f"lake{exe_suffix}"
            if cand.exists():
                lake_bin = str(cand)
                break

    if not lean_bin or not lake_bin:
        print(
            "ERROR: `lean` / `lake` toolchain not found on PATH or ELAN_HOME.",
            file=sys.stderr,
        )
        sys.exit(1)

    return env, lean_bin, lake_bin


def ensure_oleans_built(
    proofs_dir: Path, modules: list[str], env: dict[str, str], lake_bin: str
) -> Path:
    olean_root = proofs_dir / ".lake" / "build" / "lib" / "lean"
    need_build = not olean_root.exists()
    if not need_build:
        for mod in modules:
            olean_file = olean_root / (mod.replace(".", "/") + ".olean")
            src_file = proofs_dir / (mod.replace(".", "/") + ".lean")
            if not olean_file.exists():
                need_build = True
                break
            if src_file.exists() and src_file.stat().st_mtime > olean_file.stat().st_mtime:
                need_build = True
                break

    if need_build:
        proc = subprocess.run(
            [lake_bin, "--dir", str(proofs_dir), "build"],
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
        )
        if proc.returncode != 0:
            sys.stderr.write(proc.stdout)
            sys.stderr.write(proc.stderr)
            print("ERROR: `lake --dir proofs build` failed prior to axiom audit.", file=sys.stderr)
            sys.exit(1)

    return olean_root


def verify_olean_environment(
    proofs_dir: Path,
    modules: list[str],
    env: dict[str, str],
    lake_bin: str,
) -> tuple[list[str], dict[str, int]]:
    """
    Compiled `.olean` `Lean.Environment` constant-table auditor (`RT2-39`).

    Invokes `lake --dir proofs env lean --stdin` to load all compiled project `.olean` modules
    into a live `Lean.Environment` and inspects every project constant (public + `private`,
    theorems + `def`s + `OracleMain`) for `AxiomVal`, `OpaqueVal`, `unsafe`, `@[extern]`,
    `@[implemented_by]`, `@[csimp]`, and disallowed transitive axioms (including `sorryAx`).
    """
    import_lines = "\n".join(f"import {m}" for m in modules)
    audit_script = f"""import Lean
{import_lines}

open Lean

private def isProjectModuleName (n : Name) : Bool :=
  let s := n.toString
  s == "WebMcpKernel" || s.startsWith "WebMcpKernel." ||
  s == "ArbiterInvariants" || s.startsWith "ArbiterInvariants."

private def isAllowedAxiom (ax : Name) : Bool :=
  ax == ``propext || ax == ``Quot.sound || ax == ``Classical.choice

private def isCompilerIrAuxName (n : Name) : Bool :=
  let s := n.toString
  s.endsWith "._cstage1" || s.endsWith "._cstage2" ||
  (s.splitOn "._at.").length > 1 ||
  (s.splitOn "._closed_").length > 1 ||
  (s.splitOn "._spec_").length > 1

private def runOleanAudit : CoreM Unit := do
  let env ← getEnv
  let modNames := env.header.moduleNames
  let mut projectModIdxs : Std.HashSet Nat := {{}}
  for i in [:modNames.size] do
    if isProjectModuleName modNames[i]! then
      projectModIdxs := projectModIdxs.insert i

  let mut totalConsts : Nat := 0
  let mut totalTheorems : Nat := 0
  let mut totalDefs : Nat := 0
  let mut violations : Array String := #[]

  let csimpMap := (Lean.Compiler.CSimp.ext.getState env).map
  let kernelEnv := env.toKernelEnv

  for (name, cinfo) in kernelEnv.constants.map₁.toList do
    if !isCompilerIrAuxName name then
      match env.getModuleIdxFor? name with
      | none => pure ()
      | some modIdx =>
        if projectModIdxs.contains modIdx.toNat then
          totalConsts := totalConsts + 1
          let modName := modNames[modIdx.toNat]?.map Name.toString |>.getD "<unknown>"

          if Lean.isExtern env name then
            violations := violations.push s!"{{modName}}: constant `{{name}}` carries forbidden @[extern]"
          if let some impl := Lean.Compiler.getImplementedBy? env name then
            violations := violations.push s!"{{modName}}: constant `{{name}}` carries forbidden @[implemented_by {{impl}}]"
          if csimpMap.contains name then
            violations := violations.push s!"{{modName}}: constant `{{name}}` carries forbidden @[csimp]"
          if cinfo.isUnsafe then
            violations := violations.push s!"{{modName}}: forbidden unsafe constant `{{name}}`"

          match cinfo with
          | .axiomInfo _ =>
            violations := violations.push s!"{{modName}}: forbidden custom axiom declaration `{{name}}`"
          | .opaqueInfo _ =>
            violations := violations.push s!"{{modName}}: forbidden opaque declaration `{{name}}`"
          | .thmInfo _ =>
            totalTheorems := totalTheorems + 1
            let (_, st) := (Lean.CollectAxioms.collect name).run env {{}}
            for ax in st.axioms do
              if !isAllowedAxiom ax then
                violations := violations.push s!"{{modName}}: theorem `{{name}}` depends on disallowed axiom `{{ax}}`"
          | .defnInfo _ =>
            totalDefs := totalDefs + 1
            let (_, st) := (Lean.CollectAxioms.collect name).run env {{}}
            for ax in st.axioms do
              if !isAllowedAxiom ax then
                violations := violations.push s!"{{modName}}: def `{{name}}` depends on disallowed axiom `{{ax}}`"
          | .inductInfo _ | .ctorInfo _ | .recInfo _ | .quotInfo _ => pure ()

  IO.println s!"OLEAN_AUDIT_CONSTANTS {{totalConsts}}"
  IO.println s!"OLEAN_AUDIT_THEOREMS {{totalTheorems}}"
  IO.println s!"OLEAN_AUDIT_DEFS {{totalDefs}}"
  for v in violations do
    IO.println s!"OLEAN_AUDIT_VIOLATION {{v}}"
  if violations.isEmpty then
    IO.println "OLEAN_AUDIT_OK"

#eval runOleanAudit
"""

    proc = subprocess.run(
        [lake_bin, "--dir", str(proofs_dir), "env", "lean", "--stdin"],
        input=audit_script,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    if proc.returncode != 0:
        return (
            [
                "Compiled `.olean` Lean.Environment auditor failed:\n"
                + (proc.stdout + "\n" + proc.stderr).strip()
            ],
            {},
        )

    errors: list[str] = []
    stats: dict[str, int] = {}
    saw_ok = False
    for raw_line in proc.stdout.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line.startswith("OLEAN_AUDIT_CONSTANTS "):
            stats["constants"] = int(line.split()[1])
        elif line.startswith("OLEAN_AUDIT_THEOREMS "):
            stats["theorems"] = int(line.split()[1])
        elif line.startswith("OLEAN_AUDIT_DEFS "):
            stats["defs"] = int(line.split()[1])
        elif line.startswith("OLEAN_AUDIT_VIOLATION "):
            errors.append(line[len("OLEAN_AUDIT_VIOLATION "):])
        elif line == "OLEAN_AUDIT_OK":
            saw_ok = True

    if not errors and not saw_ok:
        errors.append(
            "Compiled `.olean` Lean.Environment auditor did not emit OLEAN_AUDIT_OK:\n"
            + proc.stdout.strip()
        )
    if stats.get("constants", 0) == 0:
        errors.append("Compiled `.olean` auditor inspected 0 project constants!")

    return errors, stats


def verify_kernel_axioms(
    proofs_dir: Path,
    theorems: list[TheoremRecord],
    all_modules: list[str],
    env: dict[str, str],
    lean_bin: str,
    lake_bin: str,
) -> tuple[list[str], dict[str, int]]:
    exported = [t for t in theorems if not t.is_private]
    if not exported:
        return ["No exported theorems discovered under proofs/!"], {}

    olean_root = ensure_oleans_built(proofs_dir, all_modules, env, lake_bin)

    # 1. Compiled `.olean` Lean.Environment constant-table & transitive axiom audit (`RT2-39`).
    env_errors, env_stats = verify_olean_environment(proofs_dir, all_modules, env, lake_bin)
    if env_errors:
        return env_errors, env_stats

    # 2. Cross-check `#print axioms` on every exported theorem/lemma.
    thm_modules = sorted({t.module for t in exported})
    probe_lines = [f"import {mod}" for mod in thm_modules]
    probe_lines.append("")
    for thm in exported:
        probe_lines.append(f"#print axioms {thm.full_name}")
    probe_script = "\n".join(probe_lines) + "\n"

    lean_env = env.copy()
    existing_lean_path = lean_env.get("LEAN_PATH", "")
    lean_env["LEAN_PATH"] = (
        f"{olean_root}{os.pathsep}{existing_lean_path}"
        if existing_lean_path
        else str(olean_root)
    )

    proc = subprocess.run(
        [lean_bin, "-DwarningAsError=true", "-DautoImplicit=false", "--stdin"],
        input=probe_script,
        env=lean_env,
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    if proc.returncode != 0:
        return (
            [
                "Lean kernel `#print axioms` invocation failed:\n"
                + (proc.stdout + "\n" + proc.stderr).strip()
            ],
            env_stats,
        )

    observed: dict[str, list[str]] = {}
    unparsed_lines: list[str] = []
    # Rejoin multi-line `#print axioms` entries when long theorem names wrap across lines.
    logical_lines: list[str] = []
    pending = ""
    for raw_line in proc.stdout.splitlines():
        chunk = raw_line.strip()
        if not chunk:
            continue
        if pending:
            pending = f"{pending} {chunk}"
            if "]" in chunk:
                logical_lines.append(pending)
                pending = ""
        elif "[" in chunk and "]" not in chunk:
            pending = chunk
        else:
            logical_lines.append(chunk)
    if pending:
        logical_lines.append(pending)

    for line in logical_lines:
        m_none = PRINT_NO_AXIOMS_RE.match(line)
        if m_none:
            observed[m_none.group("name")] = []
            continue
        m_list = PRINT_AXIOMS_LIST_RE.match(line)
        if m_list:
            ax_str = m_list.group("axioms").strip()
            axioms = [a.strip() for a in ax_str.split(",") if a.strip()] if ax_str else []
            observed[m_list.group("name")] = axioms
            continue
        unparsed_lines.append(line)

    errors: list[str] = []
    if unparsed_lines:
        errors.append(
            "Unexpected output from `#print axioms`: " + "; ".join(unparsed_lines)
        )

    for thm in exported:
        if thm.full_name not in observed:
            errors.append(
                f"{thm.rel_path}:{thm.line}: missing `#print axioms` output for `{thm.full_name}`"
            )
            continue
        axioms = observed[thm.full_name]
        disallowed = [a for a in axioms if a not in ALLOWED_AXIOMS]
        if disallowed:
            errors.append(
                f"{thm.rel_path}:{thm.line}: theorem `{thm.full_name}` depends on "
                f"disallowed axiom(s) {disallowed} (all axioms: {axioms})"
            )

    return errors, env_stats


def main() -> int:
    repo_root = Path(__file__).resolve().parent.parent
    proofs_dir = repo_root / "proofs"
    if not proofs_dir.is_dir():
        print(f"ERROR: proofs directory not found at {proofs_dir}", file=sys.stderr)
        return 1

    lean_files = discover_lean_files(proofs_dir)
    if not lean_files:
        print("ERROR: no .lean files found under proofs/", file=sys.stderr)
        return 1

    all_token_violations: list[str] = []
    all_theorems: list[TheoremRecord] = []
    counts_by_file: list[tuple[str, int]] = []
    all_modules: list[str] = []

    for path in lean_files:
        rel = path.relative_to(proofs_dir)
        rel_posix = f"proofs/{rel.as_posix()}"
        if rel.as_posix() != "lakefile.lean":
            all_modules.append(".".join(rel.with_suffix("").parts))
        raw = path.read_text(encoding="utf-8")
        stripped = strip_lean_comments_and_strings(raw)
        all_token_violations.extend(scan_banned_tokens(rel_posix, stripped))
        file_theorems = extract_theorems(proofs_dir, path, stripped)
        all_theorems.extend(file_theorems)
        counts_by_file.append((rel_posix, len(file_theorems)))

    if all_token_violations:
        print("FAIL: Forbidden proof tokens detected in proofs/:", file=sys.stderr)
        for v in all_token_violations:
            print(f"  - {v}", file=sys.stderr)
        return 1

    env, lean_bin, lake_bin = build_toolchain_env()
    axiom_errors, env_stats = verify_kernel_axioms(
        proofs_dir, all_theorems, sorted(set(all_modules)), env, lean_bin, lake_bin
    )
    if axiom_errors:
        print("FAIL: Kernel `.olean` Environment / `#print axioms` audit failed:", file=sys.stderr)
        for err in axiom_errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    total_theorems = sum(c for _, c in counts_by_file)
    exported_count = sum(1 for t in all_theorems if not t.is_private)
    print(" Lean 4 Zero-Axiom, `.olean` Environment & Zero-Sorry Audit Report (`proofs/`)")
    print("=" * 72)
    for rel_posix, count in counts_by_file:
        print(f"  {rel_posix:<52} : {count:>3} theorem(s)")
    print("-" * 72)
    print(f"  Total mechanized theorems/lemmas (source)            : {total_theorems:>4}")
    print(f"  Kernel `#print axioms` checked (exported)            : {exported_count:>4}")
    print(f"  Compiled `.olean` Lean.Environment constants audited : {env_stats.get('constants', 0):>4}")
    print(f"  Compiled `.olean` theorems audited (pub + private)   : {env_stats.get('theorems', 0):>4}")
    print(f"  Compiled `.olean` defs audited (incl. OracleMain)    : {env_stats.get('defs', 0):>4}")
    print(f"  Allowed standard axioms                              : {sorted(ALLOWED_AXIOMS)}")
    print("  Disallowed axioms / sorryAx / extern / unsafe / csimp:    0 (PASS)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
