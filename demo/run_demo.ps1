#!/usr/bin/env pwsh
# demo/run_demo.ps1 — Binary File Intelligence Extractor demo
#
# Analyzes three real binaries to show the tool's triage output:
#   1. notepad.exe  — clean Windows GUI app (low score expected)
#   2. cmd.exe      — clean Windows CLI shell (low score expected)
#   3. bin-intel.exe — our own stripped Rust binary (slightly elevated due to LTO+strip)
#
# Run from the project root:
#   pwsh demo/run_demo.ps1

$ErrorActionPreference = "Stop"

$BIN = ".\target\release\bin-intel.exe"
if (-not (Test-Path $BIN)) {
    Write-Host "Building release binary..." -ForegroundColor Cyan
    cargo build --release
}

Write-Host ""
Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host "  BIN-INTEL DEMO — Static Binary Triage" -ForegroundColor Cyan
Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host ""

# ── Target 1: notepad.exe ─────────────────────────────────────────────────────
Write-Host ">>> Analyzing notepad.exe (clean Windows GUI binary)" -ForegroundColor Yellow
Write-Host ""
& $BIN "C:\Windows\System32\notepad.exe" --max-strings 10
Write-Host ""

# ── Target 2: cmd.exe ─────────────────────────────────────────────────────────
Write-Host ">>> Analyzing cmd.exe (clean Windows shell)" -ForegroundColor Yellow
Write-Host ""
& $BIN "C:\Windows\System32\cmd.exe" --max-strings 10
Write-Host ""

# ── Target 3: Our own binary ──────────────────────────────────────────────────
Write-Host ">>> Analyzing bin-intel.exe itself (stripped Rust binary)" -ForegroundColor Yellow
Write-Host "    Note: Rust binaries with LTO+strip may show elevated entropy in code sections." -ForegroundColor DarkGray
Write-Host ""
& $BIN $BIN --max-strings 10
Write-Host ""

Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host "  JSON output: bin-intel <file> --json | jq ." -ForegroundColor Cyan
Write-Host "  All strings: bin-intel <file> --max-strings 0" -ForegroundColor Cyan
Write-Host "  All imports: bin-intel <file> --all-imports" -ForegroundColor Cyan
Write-Host "==========================================================" -ForegroundColor Cyan
