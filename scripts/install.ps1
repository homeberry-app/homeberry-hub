# Universal Windows PowerShell installer for Homeberry Hub.
# Downloads the checksum-verified native Windows binary — no Docker or Rust toolchain required.
#
# Usage:
#   irm https://github.com/homeberry-app/homeberry-hub/releases/latest/download/install.ps1 | iex
param(
    [string]$Version = "",
    [switch]$System,
    [switch]$NoOpen
)

$ErrorActionPreference = "Stop"

$Repo = "homeberry-app/homeberry-hub"
$ManifestUrl = if ($Version) {
    "https://github.com/$Repo/releases/download/$Version/manifest.json"
} else {
    "https://github.com/$Repo/releases/latest/download/manifest.json"
}

$Arch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString().ToLowerInvariant()
$Target = switch ($Arch) {
    "x64"   { "x86_64-pc-windows-msvc" }
    "arm64" { "aarch64-pc-windows-msvc" }
    default { throw "Unsupported Windows architecture: $Arch" }
}

Write-Host "Fetching Homeberry Hub release manifest for $Target..."
$Manifest = Invoke-RestMethod -Uri $ManifestUrl
$Asset = $Manifest.targets.$Target
if (-not $Asset -or -not $Asset.url -or -not $Asset.sha256) {
    throw "No prebuilt Windows binary found for $Target in $ManifestUrl"
}

$TempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("homeberry-hub-install-" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $TempDir | Out-Null

try {
    $ZipPath = Join-Path $TempDir "homeberry-hub.zip"
    Write-Host "Downloading $($Asset.url)..."
    Invoke-WebRequest -Uri $Asset.url -OutFile $ZipPath

    $ActualHash = (Get-FileHash -Path $ZipPath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($ActualHash -ne $Asset.sha256.ToLowerInvariant()) {
        throw "SHA-256 verification failed! Expected $($Asset.sha256), got $ActualHash."
    }
    Write-Host "Checksum verified ($ActualHash)."

    Expand-Archive -Path $ZipPath -DestinationPath $TempDir -Force
    $Bin = Join-Path $TempDir "homeberry-hub.exe"
    if (-not (Test-Path $Bin)) {
        throw "homeberry-hub.exe missing from downloaded archive."
    }

    $InstallArgs = @("install")
    if ($System) { $InstallArgs += "--system" }
    if (-not $NoOpen) { $InstallArgs += "--open" }

    & $Bin @InstallArgs
    if ($LASTEXITCODE -ne 0) {
        throw "homeberry-hub install exited with code $LASTEXITCODE"
    }
} finally {
    Remove-Item -Recurse -Force $TempDir -ErrorAction SilentlyContinue
}
