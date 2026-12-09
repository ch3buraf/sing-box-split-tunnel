# build-slim-core.ps1 -- reproducible build of the slim sing-box 1.14.4 core for armv5.
#
# Purpose: rebuild the exact binary that lives in out/sing-box-1.14.4-slim-armv5/sing-box
# (sha256 F6A34FD4556D21AC9088AD2D16BA153A2AA1204A08BA1149B2A283BD79DD62C3).
#
# Steps (each one is skipped when its artifact is already on disk):
#   1. Go 1.27.5 (windows-amd64)  -> .work/slimbuild/go
#   2. sing-box sources v1.14.4   -> .work/slimbuild/sing-box-1.14.4
#   3. cross build linux/arm (GOARM=5), CGO off
#   4. install into out/sing-box-1.14.4-slim-armv5/sing-box
#   5. print size / md5 / sha256 and compare sha256 with the expected constant
#
# Usage (from the repository root):
#   powershell -ExecutionPolicy Bypass -File tools/build-slim-core.ps1
#
# Notes:
#   - ASCII only, no interactive prompts, PowerShell 5.1 compatible.
#   - Offline-safe: when Go, the sources and the module cache are present,
#     no download and no network access happen (steps 1 and 2 are skipped).
#   - Exit code 0 only when the produced binary matches EXPECTED_SHA256.

[CmdletBinding()]
param(
    # Rebuild even if Go / sources are already present.
    [switch]$Force,
    # Do not compile: only verify the binary already installed in out/.
    [switch]$SkipBuild
)

$ErrorActionPreference = 'Stop'

# --- constants ---------------------------------------------------------------

$GoVersion = '1.27.5'
$GoZipName = "go$GoVersion.windows-amd64.zip"
$GoUrl = "https://go.dev/dl/$GoZipName"
$SingBoxTag = 'v1.14.4'
$SingBoxRepo = 'https://github.com/SagerNet/sing-box'

$ExpectedSha256 = 'F6A34FD4556D21AC9088AD2D16BA153A2AA1204A08BA1149B2A283BD79DD62C3'

# Build tags: gvisor + utls + clash_api are mandatory for this core.
$BuildTags = 'with_gvisor,with_utls,with_clash_api,badlinkname,tfogo_checklinkname0'
$LdFlags = '-X github.com/sagernet/sing-box/constant.Version=1.14.4 ' +
           '-X runtime.godebugDefault=multipathtcp=0,tlssha1=1 ' +
           '-checklinkname=0 -s -w -buildid='

# --- paths -------------------------------------------------------------------

$RepoRoot = Split-Path -Parent $PSScriptRoot
$WorkDir = Join-Path $RepoRoot '.work/slimbuild'
$GoDir = Join-Path $WorkDir 'go'
$GoExe = Join-Path $GoDir 'bin/go.exe'
$GoZip = Join-Path $WorkDir $GoZipName
$SrcDir = Join-Path $WorkDir "sing-box-$($SingBoxTag -replace '^v','')"
$OutDir = Join-Path $RepoRoot 'out/sing-box-1.14.4-slim-armv5'
$OutBin = Join-Path $OutDir 'sing-box'
$BuildBin = Join-Path $SrcDir 'sing-box-slim-armv5'

function Write-Step([string]$text) {
    Write-Host ("[slim-core] " + $text)
}

function Write-Skip([string]$text) {
    Write-Host ("[slim-core] SKIP (already present): " + $text)
}

function Write-Done([string]$text) {
    Write-Host ("[slim-core] OK: " + $text)
}

# --- helpers -----------------------------------------------------------------

function Get-Python {
    foreach ($cand in @('python', 'python3', 'py')) {
        $cmd = Get-Command $cand -ErrorAction SilentlyContinue
        if ($cmd) { return $cmd.Source }
    }
    return $null
}

function Test-ZipArchive([string]$path) {
    # zipfile.testzip() returns the first broken member, or None when the archive is intact.
    $py = Get-Python
    if (-not $py) {
        Write-Step 'python not found: skipping zip integrity check'
        return $true
    }
    $code = 'import sys,zipfile' + [Environment]::NewLine +
            'z=zipfile.ZipFile(sys.argv[1])' + [Environment]::NewLine +
            'bad=z.testzip()' + [Environment]::NewLine +
            'sys.exit(0 if bad is None else 1)'
    & $py -c $code $path
    return ($LASTEXITCODE -eq 0)
}

function Get-FileSha256([string]$path) {
    return (Get-FileHash -Path $path -Algorithm SHA256).Hash.ToUpper()
}

function Get-FileMd5([string]$path) {
    return (Get-FileHash -Path $path -Algorithm MD5).Hash.ToUpper()
}

# --- step 1: Go toolchain -----------------------------------------------------

function Ensure-Go {
    if ((Test-Path $GoExe) -and -not $Force) {
        Write-Skip "Go $GoVersion at $GoExe"
        return
    }
    if (-not (Test-Path $GoZip)) {
        Write-Step "downloading $GoUrl"
        if ($Force -and (Test-Path $GoZip)) { Remove-Item $GoZip -Force }
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        $wc = New-Object System.Net.WebClient
        $wc.Headers.Add('User-Agent', 'build-slim-core')
        $wc.DownloadFile($GoUrl, $GoZip)
        Write-Done "downloaded $GoZip"
    } else {
        Write-Skip "archive $GoZip already present"
    }
    Write-Step 'checking archive integrity (zipfile.testzip)'
    if (-not (Test-ZipArchive $GoZip)) {
        Write-Host "[slim-core] ERROR: archive $GoZip is broken" -ForegroundColor Red
        exit 2
    }
    Write-Step "unpacking with tar -xf into $WorkDir"
    if ($Force -and (Test-Path $GoDir)) { Remove-Item $GoDir -Recurse -Force }
    Push-Location $WorkDir
    try {
        & tar -xf $GoZip
        if ($LASTEXITCODE -ne 0) {
            Write-Host "[slim-core] ERROR: tar -xf failed" -ForegroundColor Red
            exit 2
        }
    } finally {
        Pop-Location
    }
    if (-not (Test-Path $GoExe)) {
        Write-Host "[slim-core] ERROR: $GoExe not found after unpack" -ForegroundColor Red
        exit 2
    }
    Write-Done "Go $GoVersion unpacked at $GoDir"
}

# --- step 2: sing-box sources -------------------------------------------------

function Ensure-Sources {
    if ((Test-Path (Join-Path $SrcDir 'go.mod')) -and -not $Force) {
        Write-Skip "sing-box $SingBoxTag sources at $SrcDir"
        return
    }
    if ($Force -and (Test-Path $SrcDir)) {
        Remove-Item $SrcDir -Recurse -Force
    }
    Write-Step "cloning $SingBoxRepo $SingBoxTag (depth 1)"
    & git clone --depth 1 --branch $SingBoxTag $SingBoxRepo $SrcDir
    if ($LASTEXITCODE -ne 0) {
        Write-Host "[slim-core] ERROR: git clone failed" -ForegroundColor Red
        exit 2
    }
    Write-Done "sources at $SrcDir"
}

# --- step 3: build ------------------------------------------------------------

function Invoke-Build {
    Write-Step "building linux/arm GOARM=5 (CGO off), tags: $BuildTags"
    $saved = @{}
    foreach ($name in @('GOOS', 'GOARCH', 'GOARM', 'CGO_ENABLED', 'GOTOOLCHAIN', 'GOROOT', 'GOPATH')) {
        $saved[$name] = [Environment]::GetEnvironmentVariable($name, 'Process')
    }
    try {
        $env:GOOS = 'linux'
        $env:GOARCH = 'arm'
        $env:GOARM = '5'
        $env:CGO_ENABLED = '0'
        $env:GOTOOLCHAIN = 'local'
        $env:GOROOT = $GoDir
        if (-not $saved['GOPATH']) {
            $env:GOPATH = Join-Path $env:USERPROFILE 'go'
        }
        Push-Location $SrcDir
        try {
            & $GoExe build -trimpath -tags $BuildTags -ldflags $LdFlags -o $BuildBin ./cmd/sing-box
            if ($LASTEXITCODE -ne 0) {
                Write-Host "[slim-core] ERROR: go build failed" -ForegroundColor Red
                exit 3
            }
        } finally {
            Pop-Location
        }
    } finally {
        foreach ($name in $saved.Keys) {
            [Environment]::SetEnvironmentVariable($name, $saved[$name], 'Process')
        }
    }
    Write-Done "built $BuildBin"
}

# --- step 4: install ----------------------------------------------------------

function Install-Binary {
    if (-not (Test-Path $OutDir)) {
        New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
    }
    Copy-Item -Path $BuildBin -Destination $OutBin -Force
    Write-Done "installed $OutBin"
}

# --- main --------------------------------------------------------------------

Write-Host '== slim sing-box 1.14.4 core build (armv5) =='
Write-Step "repository root: $RepoRoot"

if (-not (Test-Path $WorkDir)) {
    New-Item -ItemType Directory -Path $WorkDir -Force | Out-Null
}

Ensure-Go
Ensure-Sources

if ($SkipBuild) {
    Write-Skip 'build (-SkipBuild): verifying the binary already in out/'
} else {
    Invoke-Build
    Install-Binary
}

# --- step 5: verify -----------------------------------------------------------

if (-not (Test-Path $OutBin)) {
    Write-Host "[slim-core] ERROR: $OutBin not found" -ForegroundColor Red
    exit 4
}

$item = Get-Item $OutBin
$sha = Get-FileSha256 $OutBin
$md5 = Get-FileMd5 $OutBin

Write-Host '---- result ----'
Write-Host ("[slim-core] file   : {0}" -f $OutBin)
Write-Host ("[slim-core] size   : {0} bytes" -f $item.Length)
Write-Host ("[slim-core] md5    : {0}" -f $md5)
Write-Host ("[slim-core] sha256 : {0}" -f $sha)
Write-Host ("[slim-core] expect : {0}" -f $ExpectedSha256)

if ($sha -ne $ExpectedSha256) {
    Write-Host '[slim-core] ERROR: sha256 mismatch' -ForegroundColor Red
    exit 5
}
Write-Host '[slim-core] RESULT: sha256 matches the expected constant' -ForegroundColor Green
exit 0
