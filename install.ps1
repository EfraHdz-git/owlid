# Owlid installer for Windows.
#
#   irm https://raw.githubusercontent.com/EfraHdz-git/owlid/main/install.ps1 | iex
#
# Owlid's own policy treats "download and run" as high risk, so you may prefer
# to read this script first:
#   irm https://raw.githubusercontent.com/EfraHdz-git/owlid/main/install.ps1 -OutFile install.ps1
#   notepad install.ps1; powershell -ExecutionPolicy Bypass -File install.ps1
#
# It downloads the release zip, checks its SHA-256 against the release's
# checksums.txt (and that file's cosign signature when cosign is installed),
# installs owlid.exe for the current user (no admin rights) and adds it to the
# user PATH.
#
# Environment:
#   OWLID_VERSION       version to install, e.g. 1.0.0 (default: the latest release)
#   OWLID_INSTALL_DIR   where to put owlid.exe (default: %LOCALAPPDATA%\Programs\owlid)
#   OWLID_BASE_URL      release download base (for mirrors and tests)

$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"
$repo = "EfraHdz-git/owlid"
$dir = if ($env:OWLID_INSTALL_DIR) { $env:OWLID_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA "Programs\owlid" }

$arch = switch ($env:PROCESSOR_ARCHITECTURE) { "AMD64" { "amd64" } "ARM64" { "arm64" } default { throw "owlid install: unsupported architecture $($env:PROCESSOR_ARCHITECTURE)" } }

$version = $env:OWLID_VERSION
if (-not $version) {
    $version = (Invoke-RestMethod "https://api.github.com/repos/$repo/releases/latest").tag_name
}
$version = $version.TrimStart("v")
$base = if ($env:OWLID_BASE_URL) { $env:OWLID_BASE_URL } else { "https://github.com/$repo/releases/download/v$version" }
$archive = "owlid_${version}_windows_${arch}.zip"

$tmp = Join-Path ([IO.Path]::GetTempPath()) ("owlid-" + [guid]::NewGuid())
New-Item -ItemType Directory -Path $tmp | Out-Null
try {
    Write-Host "downloading owlid $version for windows/$arch"
    Invoke-WebRequest -UseBasicParsing "$base/$archive" -OutFile (Join-Path $tmp $archive)
    Invoke-WebRequest -UseBasicParsing "$base/checksums.txt" -OutFile (Join-Path $tmp "checksums.txt")

    if (Get-Command cosign -ErrorAction SilentlyContinue) {
        Invoke-WebRequest -UseBasicParsing "$base/checksums.txt.sigstore.json" -OutFile (Join-Path $tmp "checksums.txt.sigstore.json")
        & cosign verify-blob --bundle (Join-Path $tmp "checksums.txt.sigstore.json") `
            --certificate-identity-regexp "^https://github.com/$repo/\.github/workflows/release\.yml@refs/tags/v" `
            --certificate-oidc-issuer https://token.actions.githubusercontent.com (Join-Path $tmp "checksums.txt") *> $null
        if ($LASTEXITCODE -ne 0) { throw "owlid install: the checksums signature did not verify" }
        Write-Host "signature verified (cosign)"
    } else {
        Write-Host "cosign not found: checking SHA-256 only (install cosign to verify the release signature)"
    }

    $line = Get-Content (Join-Path $tmp "checksums.txt") | Where-Object { $_ -match (" " + [regex]::Escape($archive) + "$") } | Select-Object -First 1
    if (-not $line) { throw "owlid install: $archive is not listed in checksums.txt" }
    $want = ($line -split " ")[0].ToLower()
    $got = (Get-FileHash -Algorithm SHA256 (Join-Path $tmp $archive)).Hash.ToLower()
    if ($got -ne $want) { throw "owlid install: checksum mismatch for $archive" }
    Write-Host "checksum verified"

    Expand-Archive -Path (Join-Path $tmp $archive) -DestinationPath (Join-Path $tmp "x") -Force
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    $dest = Join-Path $dir "owlid.exe"
    if (Test-Path $dest) {
        # A running daemon or tray keeps the old exe locked: move it aside.
        Move-Item -Force $dest (Join-Path $dir ("owlid-old-" + (Get-Date -Format yyyyMMddHHmmss) + ".exe"))
    }
    Copy-Item (Join-Path $tmp "x\owlid.exe") $dest
    Write-Host "installed $dest"

    $userPath = [Environment]::GetEnvironmentVariable("Path", "User")
    if (-not (($userPath -split ";") -contains $dir)) {
        [Environment]::SetEnvironmentVariable("Path", ($userPath.TrimEnd(";") + ";" + $dir), "User")
        Write-Host "added $dir to your user PATH (open a new terminal to use it)"
    }
} finally {
    Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
}

Write-Host @"

Next steps:
  owlid init claude-code      # or codex, cursor, antigravity
  owlid service install       # start the daemon and the tray icon at logon
  owlid doctor                # check everything is in place
  owlid login https://your-hub.example.com   # optional: join your team's hub
"@
