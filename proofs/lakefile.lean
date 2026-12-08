import Lake
open Lake DSL

package «webmcp-proofs» where
  leanOptions := #[
    ⟨`warningAsError, true⟩,
    ⟨`autoImplicit, false⟩
  ]

@[default_target]
lean_lib WebMcpKernel

@[default_target]
lean_lib ArbiterInvariants

@[default_target]
lean_exe «webmcp-spec-oracle» where
  root := `WebMcpKernel.OracleMain
