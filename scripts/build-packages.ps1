<#
.SYNOPSIS
  Packages Zi: Web & AD Blocker for Chromium browsers (Chrome, Edge, Brave, Opera, Vivaldi)
  and Mozilla Firefox (MV3), and validates all manifests and static DNR rulesets.
#>

$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"
Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem

$root = Split-Path -Parent $PSScriptRoot
$distDir = Join-Path $root "dist"
$chromiumDir = Join-Path $distDir "chromium"
$firefoxDir = Join-Path $distDir "firefox"

function New-PortableZip {
  param(
    [string]$SourceDir,
    [string]$ZipPath
  )
  if (Test-Path $ZipPath) { Remove-Item -Force $ZipPath }
  $zip = [System.IO.Compression.ZipFile]::Open($ZipPath, [System.IO.Compression.ZipArchiveMode]::Create)
  try {
    $baseLen = $SourceDir.TrimEnd('\').Length + 1
    Get-ChildItem -Path $SourceDir -Recurse -File | ForEach-Object {
      $relPath = $_.FullName.Substring($baseLen) -replace '\\', '/'
      [System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile(
        $zip,
        $_.FullName,
        $relPath,
        [System.IO.Compression.CompressionLevel]::Optimal
      ) | Out-Null
    }
  } finally {
    $zip.Dispose()
  }
}

Write-Host "Validating JSON manifests and static DNR rulesets..." -ForegroundColor Cyan
$jsonFiles = @(
  (Join-Path $root "manifest.json"),
  (Join-Path $root "manifest.firefox.json")
) + (Get-ChildItem -Path (Join-Path $root "rules") -Filter "*.json" | Select-Object -ExpandProperty FullName)

foreach ($jf in $jsonFiles) {
  $null = Get-Content -Raw -Path $jf | ConvertFrom-Json
  Write-Host "  [OK] $jf" -ForegroundColor Green
}

if (Test-Path $distDir) {
  Remove-Item -Recurse -Force $distDir
}

New-Item -ItemType Directory -Force -Path $chromiumDir, $firefoxDir | Out-Null

$copyItems = @("assets", "rules", "src", "README.md")

foreach ($target in @($chromiumDir, $firefoxDir)) {
  foreach ($item in $copyItems) {
    $srcPath = Join-Path $root $item
    if (Test-Path $srcPath) {
      Copy-Item -Path $srcPath -Destination (Join-Path $target $item) -Recurse -Force
    }
  }
}

Copy-Item -Path (Join-Path $root "manifest.json") -Destination (Join-Path $chromiumDir "manifest.json") -Force
Copy-Item -Path (Join-Path $root "manifest.firefox.json") -Destination (Join-Path $firefoxDir "manifest.json") -Force

$chromiumZip = Join-Path $distDir "zi-web-ad-blocker-chromium.zip"
$firefoxZip = Join-Path $distDir "zi-web-ad-blocker-firefox.zip"

New-PortableZip -SourceDir $chromiumDir -ZipPath $chromiumZip
New-PortableZip -SourceDir $firefoxDir -ZipPath $firefoxZip

Write-Host "`nPackaged builds ready:" -ForegroundColor Cyan
Get-ChildItem $distDir -Filter "*.zip" | Format-Table Name, Length
