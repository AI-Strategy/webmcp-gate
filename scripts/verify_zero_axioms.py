#!/usr/bin/env python3
"""
Zero-Axiom & Forbidden-Token Formal Verification Gate (`webmcp-gate v0.4.0`).

Enforces three hard CI invariants across `proofs/**/*.lean` using Python 3 stdlib only:
  1. Lexical source audit (ignoring `--` line comments, nested `/- ... -/` block comments, and
     string/char literal interiors): fails (exit 1) if any `sorry`, `sorryAx`, `admit`,
     `axiom`, `partial`, `unsafe`, or `native_decide` token appears.
  2. Kernel `#print axioms` audit: invokes `lean --stdin` against compiled `.olean` artifacts in
     `proofs/.lake/build/lib/lean` (building via `lake --dir proofs build` if needed) to inspect
     `#print axioms` on every exported theorem/lemma in `proofs/`, failing (exit 1) if `sorryAx`
     or any non-standard axiom outside `{propext, Quot.sound, Classical.choice}` is present.
  3. Theorem inventory report: prints theorem count per `.lean` file and total theorem count,
     exiting 0 on a clean pass.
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
    r"\b(sorry|sorryAx|admit|axiom|partial|unsafe|native_decide)\b"
)

THEOREM_DECL_PATTERN = re.compile(
    r"(?:@\s*\[[^\]]*\]\s*)*"
    r"(?P<mods>(?:(?:protected|private|noncomputable|scoped|local)\s+)*)"
    r"\b(?P<kind>theorem|lemma)\s+"
    r"(?P<name>«[^»]+»|[A-Za-z_][A-Za-z0-9_'?.]*)"
)

SCOPE_TOKEN_PATTERN = re.compile(
    r"^\s*(?P<kw>namespace|section|end)(?:\s+(?P<name>[A-Za-z_«][A-Za-z0-9_'»?.]*))?\b"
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
    Replace Lean 4 comments (`-- ...` and nested `/- ... -/`) and string/character literal
    payloads with spaces while preserving newlines so line numbers remain exact.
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

    # First track line-oriented namespace/section/end transitions and theorem declarations.
    # Because theorem headers can span lines, we compute a line -> active namespace table first.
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

    # Map character offsets to 1-based line numbers.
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

    # Respect D:\.elan on Windows workstations without ever polluting C:\Users\<user>\.elan.
    win_d_elan = Path("D:/.elan")
    if os.name == "nt" and not env.get("ELAN_HOME") and win_d_elan.exists():
        env["ELAN_HOME"] = r"D:\.elan"
        tmp_dir = Path(r"D:\.elan_tmp")
        tmp_dir.mkdir(parents=True, exist_ok=True)
        env["TEMP"] = str(tmp_dir)
        env["TMP"] = str(tmp_dir)

    candidate_bins: list[Path] = []
    if env.get("ELAN_HOME"):
        candidate_bins.append(Path(env["ELAN_HOME"]) / "bin")
    if os.name == "nt" and win_d_elan.exists():
        candidate_bins.append(win_d_elan / "bin")
    home_elan = Path.home() / ".elan" / "bin"
    if home_elan.exists():
        candidate_bins.append(home_elan)

    path_entries = [str(p) for p in candidate_bins if p.exists()]
    if path_entries:
        env["PATH"] = os.pathsep.join(path_entries + [env.get("PATH", "")])

    lean_bin = shutil.which("lean", path=env.get("PATH"))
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
            [lake_bin, "--dir", str(proofs_dir), "build", *modules],
            env=env,
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            sys.stderr.write(proc.stdout)
            sys.stderr.write(proc.stderr)
            print("ERROR: `lake --dir proofs build` failed prior to axiom audit.", file=sys.stderr)
            sys.exit(1)

    return olean_root


def verify_kernel_axioms(
    proofs_dir: Path,
    theorems: list[TheoremRecord],
    env: dict[str, str],
    lean_bin: str,
    lake_bin: str,
) -> list[str]:
    exported = [t for t in theorems if not t.is_private]
    if not exported:
        return ["No exported theorems discovered under proofs/!"]

    modules = sorted({t.module for t in exported})
    olean_root = ensure_oleans_built(proofs_dir, modules, env, lake_bin)

    probe_lines = [f"import {mod}" for mod in modules]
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
    )
    if proc.returncode != 0:
        return [
            "Lean kernel `#print axioms` invocation failed:\n"
            + (proc.stdout + "\n" + proc.stderr).strip()
        ]

    observed: dict[str, list[str]] = {}
    unparsed_lines: list[str] = []
    for raw_line in proc.stdout.splitlines():
        line = raw_line.strip()
        if not line:
            continue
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

    return errors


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

    for path in lean_files:
        rel_posix = f"proofs/{path.relative_to(proofs_dir).as_posix()}"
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
    axiom_errors = verify_kernel_axioms(proofs_dir, all_theorems, env, lean_bin, lake_bin)
    if axiom_errors:
        print("FAIL: Kernel `#print axioms` audit failed:", file=sys.stderr)
        for err in axiom_errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    total_theorems = sum(c for _, c in counts_by_file)
    exported_count = sum(1 for t in all_theorems if not t.is_private)
    print(" Lean 4 Zero-Axiom & Zero-Sorry Audit Report (`proofs/`)")
    print("=" * 64)
    for rel_posix, count in counts_by_file:
        print(f"  {rel_posix:<44} : {count:>3} theorem(s)")
    print("-" * 64)
    print(f"  Total mechanized theorems/lemmas             : {total_theorems:>3}")
    print(f"  Kernel `#print axioms` checked               : {exported_count:>3}")
    print(f"  Allowed standard axioms                      : {sorted(ALLOWED_AXIOMS)}")
    print("  Disallowed axioms / sorryAx / banned tokens  :   0 (PASS)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
