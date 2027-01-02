$ErrorActionPreference = "Stop"
$RepoDir = Split-Path -Parent $PSScriptRoot
Set-Location $RepoDir

$SourcesFile = Join-Path $RepoDir "sources.local.json"
if (-not (Test-Path $SourcesFile)) {
    Write-Error "Missing sources file: $SourcesFile"
    exit 1
}

$XrayBin = Join-Path $RepoDir "bin\xray.exe"
if (-not (Test-Path $XrayBin)) {
    Write-Error "Missing xray binary: $XrayBin"
    exit 1
}

$env:XRAY_BIN = $XrayBin
node (Join-Path $RepoDir "scripts\update.js")

$files = @("pc_subscription.txt", "geo-cache.json")
foreach ($f in $files) {
    if (Test-Path (Join-Path $RepoDir $f)) {
        git add $f
    }
}

$staged = git diff --staged --name-only
if (-not $staged) {
    Write-Output "No changes in subscriptions."
    exit 0
}

$ts = (Get-Date).ToUniversalTime().ToString("yyyy-MM-dd HH:mm UTC")
git commit --amend -m "VLESS auto-subscriptions (Desktop RU, $ts)"
git push --force-with-lease origin main
Write-Output "Subscriptions updated and pushed to GitHub (single commit)."
