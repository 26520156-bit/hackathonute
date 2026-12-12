<#
.SYNOPSIS
  Automated Backup & Integrity Verification Script for AI Defense & Anti-Scam 2026 Security State.
.DESCRIPTION
  Sao lưu định kỳ dữ liệu trạng thái bảo mật (audit reports, sealed logs, guardian state,
  threat registry cache, compliance snapshots) kèm tệp manifest SHA-256 và xoay vòng lưu trữ 14 ngày.
  Tuyệt đối KHÔNG sao lưu tệp .env chứa bí mật plaintext.
#>
param(
  [string]$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path,
  [string]$BackupRoot = (Join-Path (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path ".backups\security-state"),
  [int]$RetentionDays = 14
)

$ErrorActionPreference = "Stop"
$timestamp = Get-Date -Format "yyyyMMdd-HHmmss"
$destDir = Join-Path $BackupRoot "snapshot-$timestamp"
New-Item -ItemType Directory -Path $destDir -Force | Out-Null

$targets = @(
  "services\anti-scam\.local-threat-cache.json",
  "services\anti-scam\data",
  "services\ai-defense\omega-enterprise\OMEGA_DEFENSE_BENCHMARK.md",
  "security-qa\reports\EXECUTIVE_AUDIT_SUMMARY.md",
  "security-qa\reports\MONOREPO_SAST_AUDIT.md",
  "SECURITY_20POINT_AUDIT_REPORT.md"
)

$manifest = @()

foreach ($rel in $targets) {
  $src = Join-Path $RepoRoot $rel
  if (-not (Test-Path $src)) { continue }
  $leaf = $rel -replace "[\\/:]", "_"
  $dst = Join-Path $destDir $leaf
  Copy-Item -Path $src -Destination $dst -Recurse -Force

  if ((Get-Item $dst) -is [System.IO.FileInfo]) {
    $hash = (Get-FileHash -Path $dst -Algorithm SHA256).Hash.ToLowerInvariant()
    $manifest += [PSCustomObject]@{
      source    = $rel
      backedUp  = $leaf
      sha256    = $hash
      sizeBytes = (Get-Item $dst).Length
      utcTime   = (Get-Date).ToUniversalTime().ToString("o")
    }
  }
}

$manifestPath = Join-Path $destDir "backup-manifest-sha256.json"
$manifest | ConvertTo-Json -Depth 4 | Set-Content -Path $manifestPath -Encoding UTF8

# Xoay vòng xóa bản sao lưu cũ hơn RetentionDays
$cutoff = (Get-Date).AddDays(-$RetentionDays)
Get-ChildItem -Path $BackupRoot -Directory -Filter "snapshot-*" -ErrorAction SilentlyContinue |
  Where-Object { $_.LastWriteTime -lt $cutoff } |
  Remove-Item -Recurse -Force -ErrorAction SilentlyContinue

Write-Output "[BACKUP-OK] Snapshot saved to $destDir ($($manifest.Count) hashed artifacts, retention=${RetentionDays}d)"
