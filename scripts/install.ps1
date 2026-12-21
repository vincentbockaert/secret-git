# Zero-compile, SHA-256 checksum-verified installer for secret-git (Windows PowerShell).
# Usage:
#   irm https://raw.githubusercontent.com/vincentbockaert/secret-git/main/scripts/install.ps1 | iex
# Optional env vars:
#   $env:SECRET_GIT_VERSION = "v0.1.0"
#   $env:SECRET_GIT_INSTALL_DIR = "$env:LOCALAPPDATA\secret-git"

$ErrorActionPreference = "Stop"

$Repo = "vincentbockaert/secret-git"
$InstallDir = if ($env:SECRET_GIT_INSTALL_DIR) { $env:SECRET_GIT_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA "secret-git" }

$Arch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()
switch ($Arch) {
    "X64"   { $Asset = "secret-git-x86_64-pc-windows-msvc.zip" }
    "Arm64" { $Asset = "secret-git-aarch64-pc-windows-msvc.zip" }
    default { throw "Unsupported Windows architecture: $Arch" }
}

if ($env:SECRET_GIT_VERSION) {
    $Tag = $env:SECRET_GIT_VERSION
} else {
    $Release = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repo/releases/latest"
    $Tag = $Release.tag_name
    if (-not $Tag) { throw "Could not resolve latest release tag from GitHub." }
}

$BaseUrl = "https://github.com/$Repo/releases/download/$Tag"
$TmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("sgit-install-" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $TmpDir | Out-Null

try {
    $ZipPath = Join-Path $TmpDir $Asset
    $SumsPath = Join-Path $TmpDir "SHA256SUMS.txt"

    Write-Host "Downloading secret-git $Tag ($Asset)..."
    Invoke-WebRequest -Uri "$BaseUrl/$Asset" -OutFile $ZipPath
    Invoke-WebRequest -Uri "$BaseUrl/SHA256SUMS.txt" -OutFile $SumsPath

    $ExpectedLine = Get-Content $SumsPath | Where-Object { $_ -match "\s+\*?$([regex]::Escape($Asset))$" } | Select-Object -First 1
    if (-not $ExpectedLine) { throw "Checksum for $Asset not found in SHA256SUMS.txt" }
    $ExpectedSha = ($ExpectedLine -split "\s+")[0].ToLowerInvariant()
    $ActualSha = (Get-FileHash -Path $ZipPath -Algorithm SHA256).Hash.ToLowerInvariant()

    if ($ActualSha -ne $ExpectedSha) {
        throw "SHA-256 mismatch for $Asset! Expected: $ExpectedSha, Actual: $ActualSha"
    }

    Write-Host "SHA-256 verified ($ActualSha)."
    $ExtractDir = Join-Path $TmpDir "extract"
    Expand-Archive -Path $ZipPath -DestinationPath $ExtractDir -Force

    New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
    Copy-Item (Join-Path $ExtractDir "secret-git.exe") (Join-Path $InstallDir "secret-git.exe") -Force

    $UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
    if ($UserPath -notlike "*$InstallDir*") {
        [Environment]::SetEnvironmentVariable("Path", "$UserPath;$InstallDir", "User")
        Write-Host "Added $InstallDir to your user PATH (restart your terminal to use 'secret-git')."
    }

    & (Join-Path $InstallDir "secret-git.exe") --version
} finally {
    Remove-Item -Recurse -Force $TmpDir -ErrorAction SilentlyContinue
}
