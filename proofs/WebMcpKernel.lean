import WebMcpKernel.Types
import WebMcpKernel.ToolAndOriginGuard
import WebMcpKernel.SanitizerOrdering
import WebMcpKernel.MandateAndA2aGate
import WebMcpKernel.NegotiationNonInterference
import WebMcpKernel.SybilAndSlashing

/-!
# `WebMcpKernel` — Verified Lean 4 Security Reference Monitor Umbrella Module

Exports all six pure Lean 4 (`v4.20.0`, `Init` only — zero `sorry`, zero custom axioms) verified
security kernel modules for `webmcp-gate v0.4.0`:

1. `WebMcpKernel.Types` — fixed-width `UInt64`/`BitVec 128` checked math, quotient `PrincipalId` /
   `CanonicalCallerId` identifiers, and authoritative `CurrencySpec` registry.
2. `WebMcpKernel.ToolAndOriginGuard` — RFC 6454 origin quotient, loopback CDP grammar & port
   pinning, camelCase/PascalCase verb stem tokenizer, 3-tier safety lattice, and 8-field +
   `navEpoch` rug-pull prevention.
3. `WebMcpKernel.SanitizerOrdering` — upfront raw byte cap, depth-32 parse-first JSON escape
   decoding, space-folding HTML comment stripping, linear secret scrubbing, Zero-HTML escaping,
   and 128-bit CSPRNG nonce spotlighting.
4. `WebMcpKernel.MandateAndA2aGate` — 18-variant JOSE `typ` domain separation, PCI-DSS positive
   instrument token grammar, `x402` resource/replay binding, principal-pinned AP2 Mandate Triplet &
   cumulative HNP budgets, A2A 8-state monitor + `UCP-E-000006` latch, and anchored WORM chain.
5. `WebMcpKernel.NegotiationNonInterference` — true GAAP gross-margin ceiling, 4-tier gross-list
   DoA monotonicity, 1-indexed concession decay, Goguen-Meseguer BATNA zero-oracle
   non-interference, and split-key bilateral single-spend deal compilation.
6. `WebMcpKernel.SybilAndSlashing` — Rule #1 gate-verified receipt prerequisite, quotient principal
   lookup, anti-reputation-armor `min 100` cap, Dinic max-flow bound, unconditional gate slash
   dominance, and dual-signed epoch transfer debt preservation.
-/
