<#
.SYNOPSIS
    Runs Kani Bounded Model Checking (all 8 #[kani::proof] harnesses in src/verified_kernel.rs)
    in parallel (`-j`) inside a cached Ubuntu 24.04 (glibc 2.39) Docker image so subsequent runs
    skip apt/rustup/kani-verifier installation completely.
.EXAMPLE
    .\scripts\run_kani_docker.ps1
    .\scripts\run_kani_docker.ps1 -RebuildImage
#>
[CmdletBinding()]
param(
    [string]$BaseImage = "ubuntu:24.04",
    [string]$CachedImage = "webmcp-gate-kani:ubuntu24.04",
    [switch]$RebuildImage
)

$ErrorActionPreference = "Stop"
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path

Write-Host "[Kani-Docker] Checking Docker daemon availability..." -ForegroundColor Cyan
docker info *> $null
if ($LASTEXITCODE -ne 0) {
    Write-Error "Docker daemon is not running. Start Docker Desktop and retry, or run the 'kani-cbmc-bit-precise' job in .github/workflows/formal-assurance.yml."
    exit 1
}

$ExistingImage = docker images -q $CachedImage
if ($RebuildImage -or [string]::IsNullOrWhiteSpace($ExistingImage)) {
    Write-Host "[Kani-Docker] Building cached Kani image '$CachedImage' from $BaseImage (one-time setup)..." -ForegroundColor Cyan
    $Dockerfile = @"
FROM $BaseImage
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update -qq \
    && apt-get install -y -qq curl build-essential pkg-config libssl-dev ca-certificates \
    && rm -rf /var/lib/apt/lists/*
RUN curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --default-toolchain stable
ENV PATH="/root/.cargo/bin:`${PATH}"
RUN cargo install --locked kani-verifier && cargo kani setup
WORKDIR /workspace
"@
    $Dockerfile | docker build -t $CachedImage -
    if ($LASTEXITCODE -ne 0) {
        exit $LASTEXITCODE
    }
}

Write-Host "[Kani-Docker] Running 'cargo kani --lib -j' in cached image '$CachedImage'..." -ForegroundColor Cyan
docker run --rm -v "${RepoRoot}:/workspace" $CachedImage cargo kani --lib -j
if ($LASTEXITCODE -ne 0) {
    exit $LASTEXITCODE
}
Write-Host "[Kani-Docker] All Kani harnesses verified successfully." -ForegroundColor Green
