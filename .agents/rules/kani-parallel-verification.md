# Kani Bounded Model Checking Parallel Execution Rule

## Directive
Whenever running Kani Bounded Model Checking (`cargo kani`) in `webmcp-gate` — whether via `scripts/run_kani_docker.ps1`, WSL, Linux, or CI — **always pass `-j --output-format=terse`** (e.g., `cargo kani --lib -j --output-format=terse`).

## Rationale
- `cargo kani --lib` executes `#[kani::proof]` harnesses sequentially by default.
- Heap-allocating harnesses such as `kani_principal_and_origin_canonical_idempotence` take significantly longer to unwind symbolically than the pure integer / fixed-array harnesses.
- Passing `-j` runs all harnesses in parallel across available CPU cores, cutting wall-clock verification time substantially without changing proof coverage or soundness.
